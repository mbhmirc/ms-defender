  function showReadiness(data) {
    if(!arr(data?.Checks).length) return;
    const source=arr(data.SourceHints).join(' · ');
    const heading=text(data.Platform)+(data.Build?' · Build '+text(data.Build):'')+' · Policy owner unconfirmed';
    const explain=row=>detail(text(row.Area),
      group('Observation',descriptions([['Outcome',row.State],['Observed',row.Observation],['Source',row.Source]])),
      group('Review',el('p','',text(row.NextStep))),
      group(text(data.Platform),el('p','',text(data.Guidance)),
        source && hint('Local services · '+source+'. Service presence alone cannot establish policy ownership.')));
    const render=value=>tag(text(value),value==='Review'?'warn':value==='Reported'?'ok':'info');
    main.append(grid('Runtime checks',arr(data.Checks),[
      openCol('Check','Area',explain),col('Outcome','State',render),col('Observation','Observation'),col('Source','Source')
    ],{sub:heading+'. Select a check to see the next step. These observations do not establish compliance.',
      action:tag(fmt(data.ReviewCount)+' to review',data.ReviewCount?'warn':'info'),
      filters:[['Check outcomes',r=>r.State]]}));
  }

  function showRuleCoverage(data,activity) {
    const rules=arr(data.Rules),exceptions=arr(data.RuleExceptions);
    const bad=data.MissingIds||data.ExtraActions||data.MissingActions;
    if(bad) main.append(notice(fmt(data.MissingIds)+' blank rule ID slots · '+fmt(data.MissingActions)+
      ' missing actions · '+fmt(data.ExtraActions)+' unmatched actions. Only values at the original index can be linked.'));
    if(['Length mismatch','Partial'].includes(data.ExceptionState)) main.append(notice(text(data.ExceptionState)+
      ' in rule-specific exceptions · '+fmt(data.ExceptionIds)+' identifiers and '+fmt(data.ExceptionValues)+
      ' entries. Unmatched rows are withheld.'));
    function inspect(row) {
      const match=x=>lower(x.RuleId).replace(/[{}]/g,'')===lower(row.RuleId);
      const scoped=exceptions.filter(match),assignments=arr(data.Reported).filter(match);
      const events=arr(activity?.Events).filter(x=>[1121,1122,1129].includes(x.Id)&&match(x));
      detail(text(row.Rule),group('Rule assignment',descriptions([['Identifier',row.RuleId],['Reported mode',row.Action],
        ['Preference rows',assignments.map(s=>text(s.Action)+' (index '+fmt(s.Index)+')').join(', ')],
        ['Exception lists',data.ExceptionState],['Linked rows',fmt(row.ExceptionRows)]])),
        scoped.length && group('Rule-specific exceptions',...scoped.map(x=>el('pre','',text(x.Value)))),
        group('Collected activity',data.EventsCollected?
          descriptions([['Blocks · 1121',fmt(row.Blocked)],['Audits · 1122',fmt(row.Audited)],['Overrides · 1129',fmt(row.Overrides)]])
          :hint('No event sample was collected.')),
        events.length && grid('Events for this rule',events,[col('Recorded','Timestamp'),col('Event','Id'),col('Outcome','Outcome'),col('Record','Record')]));
    }
    const note='An absent setting is shown as Not reported. Applicability depends on the platform and assigned policy. '+
      (data.EventsCollected?(data.EventsLimited?'Counts use a limited sample. ':'')+'Historical events can predate the current mode.':'No historical event sample was collected.');
    const mode=v=>tag(text(v),['Conflicting','Unknown'].includes(v)?'warn':v==='Not reported'?'neutral':'info');
    main.append(grid('ASR rule coverage',rules,[
      openCol('Rule','Rule',inspect),col('Mode','Action',mode),numCol('Exceptions','ExceptionRows'),
      ...(data.EventsCollected?[numCol('Blocks','Blocked'),numCol('Audits','Audited'),numCol('Overrides','Overrides')]:[]),
      col('Rule ID','RuleId')
    ],{sub:note,filters:[['Rule modes',x=>x.Action]],size:20}));
    if(exceptions.length) main.append(grid('Rule-specific exceptions',exceptions,[
      col('Rule','Rule'),col('Value','Value'),col('Rule ID','RuleId'),numCol('Index','Index')
    ],{sub:'Reported values are linked only to the identifier in the same position.',filters:[['Rule names',x=>x.Rule]]}));
  }

  function showMitigations(p) {
    if(!p) return;
    const records=arr(p.Settings);
    const scope=x=>x.Scope==='System'?'System':text(x.Application);
    const value=x=>x===true?'True':x===false?'False':'Unknown';
    const explain=row=>detail(text(row.Mitigation)+' · '+text(row.Setting),
      descriptions([['Scope',row.Scope],['Target',scope(row)],['Flag value',value(row.Value)],['Observation',row.Status],
        ['XML source',row.SourceFile],['Line',row.Line],['SHA-256',row.SourceHash]]),
      hint('Flags retain their XML names. A true value can describe an audit flag, an override or a restriction. Check the named setting and scope.'));
    if(p.Conflicts||p.Unparsed) main.append(notice(fmt(p.Conflicts)+' conflicting flags · '+fmt(p.Unparsed)+
      ' unparsed elements or values. Review the original policy XML before drawing conclusions.'));
    main.append(grid('Exploit protection settings',records,[
      col('Target',scope),col('Mitigation','Mitigation'),openCol('Flag','Setting',explain),col('Value',r=>value(r.Value)),
      col('Observation','Status'),numCol('Line','Line')
    ],{size:8,sub:fmt(p.Applications)+(p.Applications===1?' application':' applications')+' · '+fmt(p.SystemSections)+
      (p.SystemSections===1?' system section':' system sections')+' · '+fmt(records.length)+' reported flags. Select a flag to see the XML source. Missing flags have no inferred value.',
      filters:[['Policy scopes',r=>r.Scope],['Mitigation types',r=>r.Mitigation],['Flag values',r=>value(r.Value)]],
      blank:'The file contains no reported Boolean mitigation flags.'}));
  }
  function compareMitigations(a,b,add) {
    const policy=r=>r.Endpoint?.MitigationPolicy??r.CABIntelligence?.MitigationPolicy;
    if(!policy(a)||!policy(b)) return;
    const flags=p=>{
      const map=new Map();
      for(const row of arr(p.Settings)) {
        const parts=[row.Scope,row.Application,row.Mitigation,row.Setting];
        const key=JSON.stringify(parts.map(lower));
        if(!map.has(key)) map.set(key,{label:parts.filter(Boolean).join(' · '),values:new Set()});
        map.get(key).values.add(row.Value===true?'True':row.Value===false?'False':'Unknown');
      }
      return map;
    };
    const before=flags(policy(a)),after=flags(policy(b));
    const state=row=>row?[...row.values].sort().join(' / '):'Not reported';
    for(const key of new Set([...before.keys(),...after.keys()])) {
      const x=before.get(key),y=after.get(key);
      if(state(x)!==state(y)) add('Exploit protection',(x??y).label,state(x),state(y));
    }
  }
  function endpoint(r) {
    const e=r.Endpoint,st=e.Status||{},age=number(st.AntivirusSignatureAge);
    if(e.PolicyOnly===true) {
      showMitigations(e.MitigationPolicy);
      showDeviceControl(e.DeviceControlPolicy);
      return;
    }
    main.append(el('div','metrics',kpi('Operating mode',text(st.AMRunningMode),'Defender Antivirus','shield'),
      kpi('Signatures',age!=null&&age>=0&&age<65535?fmt(age)+' d':'—',text(st.AntivirusSignatureVersion),'calendar'),
      kpi('ASR rules',arr(e.ASR).length?fmt(e.ASR.length):'—','Preference rows reported','lock'),
      kpi('Events',Array.isArray(e.Events)?fmt(e.Events.length):'—','Collected across channels','diagnostics')));
    if(arr(e.UnavailableOrEmpty).length) main.append(notice('Unavailable or empty · '+e.UnavailableOrEmpty.map(text).join(', ')));
    showReadiness(e.Readiness);
    showMitigations(e.MitigationPolicy);
    eventJump(e.Activity);
    showDetectionEvents(e.Detections);
    const facts=flatten({Status:st,Preferences:e.Preferences,OperatingSystem:e.OperatingSystem,Management:e.Management,Proxy:e.Proxy});
    main.append(grid('Endpoint settings',facts,[col('Section','section'),col('Field','field'),col('Value','value')],{filters:[['Sections',r=>r.section]]}));
    const add=(name,rows,keys,sub,filters=[])=>{
      if(!arr(rows).length) return;
      main.append(grid(name,arr(rows),keys.map(k=>k==='Message'?openCol('Message',x=>text(x.Message).slice(0,100),row=>detail(text(row.Area),el('pre','',text(row.Message)))):col(k,k)),
        {sub,filters:filters.map(k=>[k,x=>x[k]])}));
    };
    add('Services',e.Services,['Name','State','StartType'],'Service presence alone cannot establish policy ownership.');
    if(arr(e.ASRReview?.Rules).length) showRuleCoverage(e.ASRReview,e.Activity);
    else add('Attack surface reduction',e.ASR,['RuleId','Action'],'Actions are matched by rule index.',['Action']);
    add('Global ASR exceptions',arr(e.ASRExceptions).map(Path=>({Path})),['Path'],'Reported separately from rule-specific entries.');
    add('Controlled folder access',e.ControlledFolders,['Kind','Value'],'Folders and applications visible in Defender preferences.',['Kind']);
    if(!e.Detailed) main.append(notice('Use a detailed endpoint snapshot to include events, proxy, management and firewall evidence.','info'));
    add('Security events',e.Events,['When','Area','Id','Level','Source','Message'],'Select a message for full text.',['Area','Level','Source']);
    add('Firewall profiles',e.Firewall,['Name','Enabled','DefaultInboundAction','DefaultOutboundAction','LogAllowed','LogBlocked','LogFileName']);
    add('Firewall rules',e.FirewallRules,['Name','Direction','Action','Enabled','Profile','Protocol','LocalPort','RemotePort','Program'],e.FirewallRulesTruncated?'Sample limited by the collection cap.':'Active policy store.',['Direction','Action','Enabled']);
    add('Firewall log',e.FirewallLog,['Time','Action','Protocol','Source','Destination','SourcePort','DestinationPort'],'Recent rows of the local default log.',['Action','Protocol']);
    add('Purview policies',e.Purview?.Policies,['Name','Enabled','Mode','Workload','WhenChangedUTC']);
    add('Purview rules',e.Purview?.Rules,['Name','Policy','Disabled','Mode','Workload','BlockAccess','EndpointDlpRestriction']);
  }
