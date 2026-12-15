  // A threat ID groups many detection IDs. Keep this table separate
  // from per-file execution states and never invent an ID for a missing one.
  function responseActivity(r) {
    const byId=new Map(),clocks=new Map(),unanswered=new Set();
    function lookup(ThreatId) {
      if(!byId.has(ThreatId))byId.set(ThreatId,{ThreatId,Flag:null,Summaries:0,ActiveFlags:0,InactiveFlags:0,
        UnknownFlags:0,ExecutionFlags:0,Cases:0,Blocked:0,Corroborated:0,Conflicts:0,NoActionEvents:0,
        DetectedWithoutAction:0,DetectionEvents:0,ActionEvents:0,ClockConflicts:0,
        FirstDetectionUtc:null,LastDetectionUtc:null,LastUnansweredUtc:null});
      return byId.get(ThreatId);
    }
    for(const t of r.Threats)if(t.ThreatId) {
      const row=lookup(t.ThreatId);
      row.Summaries++;
      row[t.Active===true?'ActiveFlags':t.Active===false?'InactiveFlags':'UnknownFlags']++;
      if(t.ExecutionReported)row.ExecutionFlags++;
    }
    const records=new Map(r.Detections.map(d=>[d.DetectionId,d]));
    for(const c of r.Cases) {
      if(!c.ThreatId||c.Link==='Incomplete identity')continue;
      const row=lookup(c.ThreatId);
      row.Cases++;row.DetectionEvents+=c.Detections;row.ActionEvents+=c.Responses;
      if(c.ClockConflict)row.ClockConflicts++;
      else clocks.set(c.DetectionId,row);
      if(c.Assessment==='Corroborated')row.Corroborated++;
      if(c.Assessment==='Conflicting results')row.Conflicts++;
      if(!c.Responses)row.NoActionEvents++;
      if(c.Records!==1)continue;
      const item=records.get(c.DetectionId);
      if(item.ExecutionId===1)row.Blocked++;
      if(item.StatusId===1&&!c.Responses) {
        row.DetectedWithoutAction++;
        unanswered.add(c.DetectionId);
      }
    }
    for(const e of r.Events) {
      const row=clocks.get(e.DetectionId);
      if(e.Id!==1116||!row)continue;
      if(!row.FirstDetectionUtc||e.Timestamp<row.FirstDetectionUtc)row.FirstDetectionUtc=e.Timestamp;
      if(!row.LastDetectionUtc||e.Timestamp>row.LastDetectionUtc)row.LastDetectionUtc=e.Timestamp;
      if(unanswered.has(e.DetectionId)&&(!row.LastUnansweredUtc||e.Timestamp>row.LastUnansweredUtc))
        row.LastUnansweredUtc=e.Timestamp;
    }
    for(const row of byId.values())row.Flag=row.ActiveFlags?(row.InactiveFlags?'Mixed':'Active'):
      !row.Summaries?'No summary':row.UnknownFlags?'Unknown':'Inactive';
    return [...byId.values()];
  }

  // Rebuild every link when importing a saved report. Numeric event IDs
  // are not record numbers. Keep the 64-bit identifiers as decimal strings.
  function validResponse(report) {
    try {
      const check=ok=>{if(!ok)throw Error('Response record');};
      const schema=(value,fields)=>{
        const names=fields.split(' ');
        check(value&&typeof value==='object'&&!Array.isArray(value)&&Object.keys(value).length===names.length&&
          names.every(k=>Object.hasOwn(value,k)));
      };
      const same=(saved,current)=>{
        schema(saved,Object.keys(current).join(' '));
        for(const [key,value] of Object.entries(current))check(saved[key]===value);
      };
      const byte=x=>x===null||(Number.isInteger(x)&&x>=0&&x<=255);
      const flag=x=>x===null||typeof x==='boolean';
      const code=x=>x===null||(typeof x==='string'&&/^0x[0-9A-F]{8}$/.test(x));
      const zero='0x00000000',nonzero=x=>x!==null&&x!==zero;
      const label=x=>['EICAR label','Other label','Missing'].includes(x);
      const guid=x=>x===null||(typeof x==='string'&&x!=='00000000-0000-0000-0000-000000000000'&&
        /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(x));
      const id=x=>typeof x==='string'&&/^[1-9]\d{0,19}$/.test(x)&&BigInt(x)<=18446744073709551615n;
      const time=x=>typeof x==='string'&&/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$/.test(x)&&
        !x.startsWith('0000')&&new Date(x).toISOString()===x.slice(0,23)+'Z';
      const ticks=x=>BigInt(Date.parse(x))*10000n+BigInt(x.slice(23,27));
      const failed=d=>d.StatusId>=100||nonzero(d.ErrorCode);
      const expected=action=>({1:2,2:3,3:4,10:6})[action];
      const r=report.ResponseHistory;
      check(report.ReportMetadata.Kind==='Response'&&report.ReportMetadata.SchemaVersion===3&&!report.ReportMetadata.Redacted);
      schema(r,'Coverage Summary Cases Detections Events Threats'+(Object.hasOwn(r,'Activity')?' Activity':''));
      const c=r.Coverage;
      schema(c,'StartedUtc FinishedUtc Limit Detections Threats Events SkippedDetections SkippedThreats SkippedEvents');
      check(time(c.StartedUtc)&&time(c.FinishedUtc)&&c.StartedUtc<=c.FinishedUtc&&Number.isInteger(c.Limit)&&c.Limit>=1&&c.Limit<=10000);
      for(const field of ['Detections','Events','Threats']){
        const rows=r[field],skipped=c['Skipped'+field],read=rows.length+skipped;
        check(Array.isArray(rows)&&Number.isInteger(skipped)&&skipped>=0&&read<=c.Limit&&
          ((c[field]==='Available'&&!skipped)||(c[field]==='Limited'&&read===c.Limit)||
          (c[field]==='Partial'&&skipped>0)||(c[field]==='Interrupted'&&read>0)||(c[field]==='Unavailable'&&!read)));
      }
      const totals={Detections:r.Detections.length,Threats:r.Threats.length,Events:r.Events.length,MissingRecordIds:0,
        MissingEventIds:0,Blocked:0,ActiveReported:0,ExecutionReported:0,SuccessWithError:0,FollowUp:0,
        EventErrors:0,DetectionErrors:0,ClockConflicts:0,Cases:0,Repeated:0,Paired:0,Corroborated:0,Review:0};
      const groups=new Map();
      const add=(x,kind)=>{
        const key=x.DetectionId;
        check(guid(key)&&(x.ThreatId===null||id(x.ThreatId)));
        if(!key){totals[kind==='records'?'MissingRecordIds':'MissingEventIds']++;return;}
        if(!groups.has(key))groups.set(key,{records:[],signals:[],threats:new Set(),labels:new Set()});
        const g=groups.get(key);
        g[kind].push(x);g.threats.add(x.ThreatId);
        if(x.Label&&x.Label!=='Missing')g.labels.add(x.Label);
      };
      for(const t of r.Threats) {
        schema(t,'ThreatId Label SeverityId Active ExecutionReported');
        check((t.ThreatId===null||id(t.ThreatId))&&label(t.Label)&&byte(t.SeverityId)&&flag(t.Active)&&flag(t.ExecutionReported));
        if(t.Active)totals.ActiveReported++;
        if(t.ExecutionReported)totals.ExecutionReported++;
      }
      for(const d of r.Detections) {
        schema(d,'DetectionId ThreatId DetectedUtc ChangedUtc RemediationUtc ExecutionId StatusId ActionId SourceId Success ErrorCode Additional');
        check([d.DetectedUtc,d.ChangedUtc,d.RemediationUtc].every(t=>t===null||time(t))&&
          [d.StatusId,d.ActionId,d.ExecutionId,d.SourceId].every(byte)&&flag(d.Success)&&code(d.ErrorCode)&&code(d.Additional));
        if(d.ExecutionId===1)totals.Blocked++;
        if(d.Success&&failed(d))totals.SuccessWithError++;
        if(nonzero(d.Additional))totals.FollowUp++;
        add(d,'records');
      }
      let last=0n;
      for(let i=r.Events.length-1;i>=0;i--){
        const e=r.Events[i];
        schema(e,'Record Timestamp Id DetectionId ThreatId ActionId ErrorCode Label');
        check(id(e.Record)&&BigInt(e.Record)<=9223372036854775807n&&BigInt(e.Record)>last&&time(e.Timestamp)&&
          [1116,1117,1118,1119].includes(e.Id)&&byte(e.ActionId)&&code(e.ErrorCode)&&label(e.Label));
        last=BigInt(e.Record);
        add(e,'signals');
      }
      const eventError=e=>e.Id>1117||(e.Id===1117&&nonzero(e.ErrorCode));
      totals.EventErrors=r.Events.filter(eventError).length;
      const detectionError=e=>e.Id===1116&&nonzero(e.ErrorCode);
      totals.DetectionErrors=r.Events.filter(detectionError).length;
      const limited=c.Events!=='Available'||c.Detections!=='Available';
      check(Array.isArray(r.Cases)&&r.Cases.length===groups.size);
      for(const [DetectionId,{records,signals,threats,labels}] of groups) {
        const d=records[0],detect=signals.filter(e=>e.Id===1116),actions=signals.filter(e=>e.Id!==1116);
        const first=detect.at(-1),end=actions.at(-1),errors=actions.filter(eventError).length;
        const missing=threats.delete(null),conflict=threats.size>1||labels.size>1;
        const inverted=signals.some((e,i)=>i>0&&signals[i-1].Timestamp>e.Timestamp);
        const ClockConflict=inverted||signals.some(e=>e.Timestamp>c.FinishedUtc)||records.some(t=>
          [t.DetectedUtc,t.RemediationUtc,t.ChangedUtc].some(x=>x&&x>c.FinishedUtc)||
          !!t.DetectedUtc&&[t.RemediationUtc,t.ChangedUtc].some(x=>x&&x<t.DetectedUtc));
        const DetectionErrors=detect.filter(detectionError).length;
        if(ClockConflict)totals.ClockConflicts++;
        const link=conflict?'Identity conflict':missing?'Incomplete identity':!first?(end?'Action only':'No events'):
          !end?'Detection only':inverted||signals[0].Id!==1116||signals.at(-1).Id===1116?'Ordering conflict':'Paired';
        let delay=null;
        if(link==='Paired')totals.Paired++;
        if(link==='Paired'&&!ClockConflict) {
          const delta=ticks(end.Timestamp)-ticks(first.Timestamp);
          delay=String(delta/10000n)+'.'+String(delta%10000n).padStart(4,'0');
        }
        let assessment;
        if(records.length>1)assessment='Ambiguous records';
        else if(conflict)assessment='Identity conflict';
        else if(d?.Success&&(failed(d)||errors))assessment='Conflicting results';
        else if(errors||(d&&(failed(d)||d.Success===false)))assessment='Action error';
        else if(DetectionErrors)assessment='Detection error';
        else if(ClockConflict)assessment='Clock conflict';
        else if(d&&nonzero(d.Additional))assessment='Follow-up indicated';
        else if(!d||link!=='Paired')assessment='Incomplete history';
        else if(limited)assessment='Limited history';
        else if(signals.some(e=>(e.Id!==1116&&!expected(e.ActionId))||e.ErrorCode!==zero)||!d.Success||d.ErrorCode!==zero||
          d.Additional!==zero||![1,4].includes(d.ExecutionId)||d.ActionId!==end.ActionId||d.StatusId!==expected(end.ActionId))
          assessment='Review status';
        else {assessment='Corroborated';totals.Corroborated++;}
        if(detect.length>1)totals.Repeated++;
        same(r.Cases[totals.Cases++],{DetectionId,ThreatId:conflict?null:[...threats][0]??null,Link:link,Assessment:assessment,
          Records:records.length,Detections:detect.length,Responses:actions.length,EventErrors:errors,DetectionErrors,ClockConflict,
          DetectionRecord:first?.Record??null,ActionRecord:end?.Record??null,
          DetectedUtc:first?.Timestamp??null,ActionUtc:end?.Timestamp??null,DelayMs:delay});
      }
      totals.Review=groups.size-totals.Corroborated;
      same(r.Summary,totals);
      const calculated=responseActivity(r);
      if(Object.hasOwn(r,'Activity')) {
        check(Array.isArray(r.Activity)&&r.Activity.length===calculated.length);
        calculated.forEach((value,i)=>same(r.Activity[i],value));
      }
      return true;
    } catch {return false;}
  }
  function showResponse(report) {
    if(!validResponse(report)) {
      main.append(notice('Invalid response history. Check the source counts, IDs, event order and response records.'));
      return;
    }
    const r=report.ResponseHistory,s=r.Summary,c=r.Coverage;
    const groups=['Cases','Threat activity','Service records','Events','Threat summaries','Sources'];
    const sources=[
      {field:'Detections',name:'Get-MpThreatDetection',order:'Provider order'},
      {field:'Events',name:'Defender Operational',order:'Newest event first'},
      {field:'Threats',name:'Get-MpThreat',order:'Provider order'}
    ].map(({field,name,order})=>({Source:name,Order:order,State:c[field],Retained:r[field].length,
      Skipped:c['Skipped'+field],Limit:c.Limit,Start:c.StartedUtc,Finish:c.FinishedUtc}));
    const partial=sources.filter(x=>x.State!=='Available');
    const noThreats=c.Threats==='Unavailable'||!r.Threats.length;
    const yes=x=>x===true?'Yes':x===false?'No':'Unknown';
    const execution=d=>({0:'Unknown',1:'Blocked',2:'Allowed',3:'Executing',4:'Not executing'})[d.ExecutionId]||
      (d.ExecutionId===null?'Unknown':'Unmapped');
    const status=d=>({0:'Unknown',1:'Detected',2:'Cleaned',3:'Quarantined',4:'Removed',5:'Allowed',6:'Blocked'})[d.StatusId]||
      (d.StatusId>=100?'Action issue':d.StatusId===null?'Unknown':'Unmapped');
    const error=v=>v==='0x80508023'?'Threat not found · '+v:text(v);
    const failed=v=>v!==null&&v!=='0x00000000';
    const event=e=>e.Id===1116?(failed(e.ErrorCode)?'Detection error':'Detection'):
      e.Id>=1118||failed(e.ErrorCode)?'Action error':!e.ErrorCode?'Code missing':
      ({1:'Clean',2:'Quarantine',3:'Remove',6:'Allow',8:'User defined',9:'No action',10:'Block'})[e.ActionId]||'Action unclear';
    const follow=d=>{
      if(d.Additional===null)return 'Unknown';
      const n=Number(d.Additional),names=[];
      for(const [mask,label] of [[4,'Full scan'],[8,'Restart'],[16,'Manual steps'],[32768,'Offline scan']])
        if(n&mask)names.push(label);
      if(n&~32796)names.push('Other flags');
      return names.join(' · ')||'None';
    };
    const tone=v=>v==='Corroborated'?'info':['Conflicting results','Detection error','Action error','Identity conflict','Clock conflict'].includes(v)?'bad':'warn';
    const available=(source,value)=>c[source]==='Unavailable'?'—':fmt(value);
    const flagged=r.Threats.filter(t=>t.Active===null).length;
    const mask=d=>d.Additional?follow(d)+' · '+d.Additional:'Unknown';
    main.append(el('div','metrics',
      kpi('Detection IDs',c.Detections==='Unavailable'&&c.Events==='Unavailable'?'—':fmt(s.Cases),fmt(s.Paired)+' ordered event pairs','response'),
      kpi('Blocked state',available('Detections',s.Blocked),fmt(s.Detections)+' individual records','shield'),
      kpi('Success with error',available('Detections',s.SuccessWithError),'Service result conflicts','alert','purple'),
      kpi('Active flags',noThreats||flagged===s.Threats?'—':fmt(s.ActiveReported),
        fmt(s.Threats)+' threat summaries'+(flagged?' · '+fmt(flagged)+' unknown':''),'device')));
    if(partial.length)main.append(notice('Incomplete coverage. '+partial.map(x=>x.Source+' · '+x.State).join(' / ')+
      '. Counts include only the records available here.'));
    if(s.MissingEventIds+s.MissingRecordIds)main.append(notice(fmt(s.MissingEventIds)+' events and '+fmt(s.MissingRecordIds)+
      ' service records lack a valid detection ID. They remain in their source views.'));
    const issues=[];
    if(s.ClockConflicts)issues.push(fmt(s.ClockConflicts)+(s.ClockConflicts===1?' case with a time conflict':' cases with time conflicts'));
    if(s.DetectionErrors)issues.push(fmt(s.DetectionErrors)+(s.DetectionErrors===1?' detection event with an error':' detection events with errors'));
    if(issues.length)main.append(notice(issues.join(' · ')+'. Check the original history.'));
    if(!s.Cases)main.append(notice('No detection IDs could be linked in this sample. Review source coverage and Protection History.', 'info'));
    const target=el('div','review-target'),nav=el('div','review-nav');
    const cases=new Map(r.Cases.map(row=>[row.DetectionId,row]));
    const labels=new Map(),recordMap=new Map();
    for(const e of r.Events)if(e.DetectionId&&e.Label!=='Missing'){
      const was=labels.get(e.DetectionId);
      labels.set(e.DetectionId,was&&was!==e.Label?'Mixed labels':e.Label);
    }
    const labelOf=item=>labels.get(item.DetectionId)||'Missing';
    for(const d of r.Detections)if(d.DetectionId)recordMap.set(d.DetectionId,d);
    const summary=c=>c.Records===1?recordMap.get(c.DetectionId):null;
    const showId=v=>v===null?'No ID':v;
    const stamp=v=>v?dateLabel(v)+' UTC':'—';
    const activity=r.Activity||responseActivity(r),byId=new Map(activity.map(x=>[x.ThreatId,x]));
    const groupOf=x=>x.Link==='Incomplete identity'?null:byId.get(x.ThreatId);
    const pending=x=>!x.Responses&&summary(x)?.StatusId===1;
    const missing=r.Cases.filter(x=>groupOf(x)?.ActiveFlags&&pending(x));
    const onlyMissing={rows:missing,label:'Detected status without an action event under a threat ID with an active flag'};
    const omitted=r.Cases.length-activity.reduce((sum,row)=>sum+row.Cases,0);
    if(s.ActiveReported) {
      const mixed=activity.filter(t=>t.Flag==='Mixed').length;
      const noId=r.Threats.filter(t=>t.Active&&!t.ThreatId).length;
      const facts=[];
      if(missing.length)facts.push(fmt(missing.length)+(missing.length===1?' detection has':' detections have')+
        ' status 1 (Detected) and no matching action event for a threat ID with an active flag.');
      if(noId)facts.push(fmt(noId)+(noId===1?' active flag has':' active flags have')+' no threat ID.');
      if(mixed)facts.push(fmt(mixed)+(mixed===1?' threat ID has':' threat IDs have')+' conflicting flags.');
      const alertPanel=panel(head('Windows reported an active threat flag',
          'Snapshot taken '+stamp(c.FinishedUtc),tag('Review now','bad')),
        body(hint('Check Windows Security → Virus & threat protection → Protection history. A blocked detection alone cannot confirm cleanup. '+
          'Threat-wide flags cannot establish that an individual file ran.'),
          facts.length?hint(facts.join(' ')):null,
          el('div','actions',missing.length?button('Review missing actions',()=>change('Cases',onlyMissing),'primary'):null,
            button('Review active flags',()=>change('Threat summaries',{active:true})))));
      alertPanel.classList.add('response-alert');
      main.append(alertPanel);
    }
    main.append(nav,target);
    const idCol=()=>col('Detection ID','DetectionId',v=>v?button(v,()=>inspect(cases.get(v)),'link'):showId(v));
    const durationCol=col('Delay (ms)','DelayMs',v=>v==null?'—':fmt(Number(v),4),true);
    function inspect(item) {
      const match=x=>x.DetectionId===item.DetectionId;
      const records=r.Detections.filter(match),events=r.Events.filter(match).reverse();
      const timeline=el('ol','response-timeline');
      for(const e of (events.length<=16?events:[...events.slice(0,7),null,...events.slice(-8)])) {
        if(e===null){timeline.append(el('li','',fmt(events.length-15)+' more events in the Events view'));continue;}
        timeline.append(el('li',e.Id>=1118||failed(e.ErrorCode)?'issue':'',
          el('strong','',e.Id+' · '+event(e)),el('time','',e.Timestamp),hint('Record '+e.Record+' · '+e.Label),
          el('span','',e.ActionId===null?'No action ID':'Action '+e.ActionId,' · ',error(e.ErrorCode))));
      }
      detail('Detection history',
        el('div','actions',tag(item.Assessment,tone(item.Assessment)),tag(item.Link)),
        descriptions([['Detection ID',item.DetectionId],['Threat ID',item.ThreatId],['Event interval (ms)',item.DelayMs],
          ['Clock conflict',yes(item.ClockConflict)],['Detection errors',item.DetectionErrors],['Action errors',item.EventErrors]]),
        groupOf(item)&&hint('Threat-wide active flag · '+groupOf(item).Flag+'. This is a summary for the threat ID.'),
        pending(item)&&notice('No matching action event was retained for this detection. Check its current status in Protection history.'),
        ...records.slice(0,6).map(d=>group('Service record',descriptions([
          ['Execution state',execution(d)+' · '+text(d.ExecutionId)],['Status',status(d)+' · '+text(d.StatusId)],
          ['Action ID',d.ActionId],['Success flag',yes(d.Success)],['Status error',error(d.ErrorCode)],['Follow-up flags',mask(d)],
          ['First detected',d.DetectedUtc],['Status changed',d.ChangedUtc],['Remediation time',d.RemediationUtc]]))),
        records.length>6&&hint('Showing the first six matching records. Search the full detection ID in Service records.'),
        events.length?group('Operational events in record order',timeline):hint('No event with this detection ID was retained.'),
        hint('An event interval measures time between log entries. Review any conflict in Windows Security under Protection History.'));
    }
    let table;
    function change(next,scope=null) {
      table?.dispose?.();
      let rows,cols,options,title;
      if(next==='Cases') {
        title='Detection cases';
        rows=scope?.rows||r.Cases;
        const reviewed=rows.filter(x=>x.Assessment==='Corroborated').length;
        cols=[col('Detection ID','DetectionId',(v,row)=>{
            const inspectButton=button('Inspect',()=>inspect(row),'link');
            inspectButton.title='Inspect '+v;
            return el('span','response-key',inspectButton,el('small','muted','…'+v.slice(-8)));
          }),
          col('Assessment','Assessment',v=>tag(v,tone(v))),col('Event link','Link'),
          col('Execution',d=>summary(d)?execution(summary(d)):null),col('Service error',d=>summary(d)?.ErrorCode,error),
          col('Detected UTC','DetectedUtc',stamp),durationCol,numCol('Service rows','Records'),numCol('Detections','Detections'),
          numCol('Actions','Responses'),numCol('Action errors','EventErrors'),numCol('Detection errors','DetectionErrors'),
          col('Clock conflict','ClockConflict'),col('Threat ID','ThreatId'),col('Detection record','DetectionRecord'),
          col('Action record','ActionRecord'),col('Action UTC','ActionUtc'),col('Event label',labelOf)];
        options={sort:5,action:scope?button('Show all cases',()=>change('Cases')):null,
          sub:(scope?scope.label+'. ':'')+fmt(rows.length-reviewed)+' to review · '+fmt(reviewed)+' corroborated. Corroboration means a service status and a protective action agree. Cleanup still needs separate verification.',
          filters:[['Assessment',x=>x.Assessment],['Event link',x=>x.Link],['Event label',labelOf]],
          columnsLabel:'Case columns',columnSets:{Summary:['Detection ID','Assessment','Event link','Execution','Service error','Detected UTC','Delay (ms)'],
            'Event counts':['Detection ID','Service rows','Detections','Actions','Action errors','Detection errors','Clock conflict'],
            'Record links':['Detection ID','Threat ID','Event label','Detection record','Action record','Detected UTC','Action UTC'],'All columns':null}};
      } else if(next==='Threat activity') {
        title='Activity by threat ID';
        rows=activity;
        cols=[col('Threat ID','ThreatId',(id,row)=>row.Cases?
            button(id,()=>change('Cases',{label:'Threat ID '+id,rows:r.Cases.filter(x=>groupOf(x)?.ThreatId===id)}),'link'):id),
          col('Flag','Flag',v=>tag(v,v==='Active'||v==='Mixed'?'bad':v==='Inactive'?'info':'warn')),
          numCol('Cases','Cases'),numCol('Blocked','Blocked'),numCol('Conflicts','Conflicts'),
          numCol('Detected without action','DetectedWithoutAction'),col('Most recent detection UTC','LastDetectionUtc',stamp),
          numCol('No action event','NoActionEvents'),numCol('Corroborated','Corroborated'),
          numCol('Detection events','DetectionEvents'),numCol('Action events','ActionEvents'),numCol('Clock conflicts','ClockConflicts'),
          col('First detection UTC','FirstDetectionUtc',stamp),col('Most recent without action UTC','LastUnansweredUtc',stamp),
          numCol('Summaries','Summaries'),numCol('Active','ActiveFlags'),numCol('Inactive','InactiveFlags'),
          numCol('Unknown','UnknownFlags'),numCol('Execution flags','ExecutionFlags')];
        const gap=omitted?fmt(omitted)+(omitted===1?' case omitted':' cases omitted')+' due to missing or conflicting threat IDs. ':'';
        options={sort:5,sub:gap+'Select a threat ID for its cases. Blocked and Detected require one service record per case. '+
          'Detected without action means status 1 with no retained action event. Times use event 1116 and exclude cases with conflicting clocks.',
          filters:[['Threat flag',x=>x.Flag]],columnsLabel:'Activity columns',
          columnSets:{Overview:['Threat ID','Flag','Cases','Blocked','Conflicts','Detected without action','Most recent detection UTC'],
            Flags:['Threat ID','Flag','Summaries','Active','Inactive','Unknown','Execution flags'],
            History:['Threat ID','Detection events','Action events','No action event','Clock conflicts','First detection UTC','Most recent detection UTC','Most recent without action UTC'],
            'All columns':null}};
      } else if(next==='Service records') {
        title='Individual detections';
        rows=r.Detections;
        cols=[col('Execution',execution),col('Status',status),col('Success','Success'),col('Error','ErrorCode',error),
          col('Follow-up',follow),col('Detected UTC','DetectedUtc',stamp),idCol(),col('Threat ID','ThreatId'),col('Execution ID','ExecutionId'),
          col('Status ID','StatusId'),col('Action ID','ActionId'),col('Source ID','SourceId'),col('Additional mask','Additional'),
          col('Change UTC','ChangedUtc'),col('Remediation UTC','RemediationUtc')];
        options={sort:5,sub:'Get-MpThreatDetection reports execution, status and action success independently. Use the numeric fields when reviewing provider-specific codes.',
          filters:[['Execution state',execution],['Provider status',status],['Success flag',d=>yes(d.Success)]],
          columnsLabel:'Record columns',columnSets:{Results:['Execution','Status','Success','Error','Follow-up','Detected UTC','Detection ID'],
            'Original codes':['Detection ID','Threat ID','Execution ID','Status ID','Action ID','Source ID','Additional mask','Error'],
            Times:['Detection ID','Detected UTC','Change UTC','Remediation UTC'],'All columns':null}};
      } else if(next==='Events') {
        title='Response events';
        rows=r.Events;
        cols=[col('Record','Record'),col('Event','Id'),col('Result',event),col('Recorded UTC','Timestamp',stamp),col('Error','ErrorCode',error),
          col('Label','Label'),idCol(),col('Threat ID','ThreatId'),col('Action ID','ActionId')];
        options={sub:'A test label alone cannot verify an EICAR test. Use a fresh path, event record boundary and matching detection ID.',
          filters:[['Event type',e=>e.Id],['Result',event],['Threat label',e=>e.Label]]};
      } else if(next==='Threat summaries') {
        title=next;
        rows=r.Threats;
        cols=[col('Threat ID','ThreatId'),col('Label','Label'),col('Active','Active',yes),col('Execution reported','ExecutionReported',yes),
          col('Severity ID','SeverityId')];
        options={sub:'These flags describe the threat as a whole. A recorded execution flag cannot establish that an individual file ran.',
          filters:[['Active flag',t=>yes(t.Active),scope?.active?'Yes':'']]};
      } else {
        title='Source coverage';
        rows=sources;
        cols=[col('Source','Source'),col('Coverage','State',v=>tag(v,v==='Available'?'info':'warn')),numCol('Retained','Retained'),
          numCol('Skipped','Skipped'),numCol('Limit','Limit'),col('Order','Order'),col('Start UTC','Start'),col('End UTC','Finish')];
        options={sub:'Queries ran separately. Skipped rows were unreadable. Limits apply per source. Even an available source reflects only retained Windows history.'};
      }
      table=grid(title,rows,cols,options);
      target.replaceChildren(table);
      nav.replaceChildren(segments('Response views',groups,next,change));
    }
    change(s.Cases?'Cases':'Sources');
  }
