  // Three-valued matching preserves missing attributes and missing groups.
  // Never run policy text as a regular expression. A star matches a sequence.
  function devicePattern(pattern,value) {
    let i=0,j=0,star=-1,retry=0;
    while(j<value.length) {
      if(pattern[i]==='*') { star=i++;retry=j; }
      else if(pattern[i]===value[j]) { i++;j++; }
      else if(star<0) return false;
      else { i=star+1;j=++retry; }
    }
    while(pattern[i]==='*') i++;
    return i===pattern.length;
  }
  function showDeviceControl(dc) {
    if(!dc) return;
    const groups=arr(dc.Groups),rules=arr(dc.Rules),entries=arr(dc.Entries),properties=arr(dc.Descriptors);
    const groupMap=new Map(groups.map(g=>[g.GroupId,g])),descriptors=new Map();
    const groupName=id=>groupMap.get(id)?.Name||text(id);
    const names=ids=>arr(ids).map(groupName).join(' · ');
    const source=x=>[['Source',x.SourceFile],['SHA-256',x.SourceHash]];
    const count=(n,label,plural=label+'s')=>fmt(n)+' '+(n===1?label:plural);
    const fields=new Map(),types=new Set();
    for(const prop of properties) {
      if(!descriptors.has(prop.GroupId)) descriptors.set(prop.GroupId,[]);
      descriptors.get(prop.GroupId).push(prop);
      if(prop.Supported===true&&groupMap.get(prop.GroupId)?.Type==='Device'&&typeof prop.Property==='string') types.add(prop.Property);
    }
    const form=el('div','device-fields'),result=el('div','device-results');
    for(const k of [...types].sort().slice(0,16)) {
      const field=el('input');
      field.type='text';field.autocomplete='off';field.spellcheck=false;field.maxLength=1024;
      field.setAttribute('aria-label',k);
      field.placeholder=k==='VID_PID'?'1234_ABCD':k==='PrimaryId'?'RemovableMediaDevices':'Unknown';
      fields.set(k,field);form.append(el('label','picker',k,field));
    }
    const noticeText=[count(groups.length,'group'),count(rules.length,'rule'),count(entries.length,'entry','entries'),
      count(number(dc.MissingGroups)??0,'unresolved group'),'Reported default · '+text(dc.DefaultEnforcement)].join(' · ');
    const summary=el('div','run-times device-summary');
    summary.setAttribute('aria-live','polite');
    function matches(prop) {
      if(prop.Supported!==true||typeof prop.Value!=='string'||prop.Value.length>1024) return null;
      let actual=fields.get(prop.Property)?.value.trim().toUpperCase();
      if(!actual) return null;
      const pattern=prop.Value.toUpperCase();
      if(prop.Property==='VID_PID') {
        actual=actual.replace(/^VID_([A-F0-9]{4})&PID_([A-F0-9]{4})$/,'$1_$2');
        if(!/^[A-F0-9]{4}_[A-F0-9]{4}$/.test(actual)) return null;
      }
      if(pattern.includes('?')||pattern.includes('*')&&!['VID_PID','InstancePathId','HardwareId','DeviceId','SerialNumberId'].includes(prop.Property)) return null;
      return devicePattern(pattern,actual);
    }
    function evaluate(group) {
      if(group.Supported!==true||group.Type!=='Device') return null;
      const tests=(descriptors.get(group.GroupId)||[]).map(matches);
      if(!tests.length||tests.length!==group.Properties) return null;
      const all=['MatchAll','MatchExcludeAll'].includes(group.MatchType);
      const any=['MatchAny','MatchExcludeAny'].includes(group.MatchType);
      if(!all&&!any) return null;
      const decisive=all?false:true;
      const match=tests.includes(decisive)?decisive:tests.includes(null)?null:all;
      return match==null?null:group.MatchType.startsWith('MatchExclude')?!match:match;
    }
    function review() {
      const states=new Map(groups.map(g=>[g.GroupId,evaluate(g)]));
      function scope(rule) {
        const include=arr(rule.Included).map(id=>states.get(id)),exclude=arr(rule.Excluded).map(id=>states.get(id));
        if(rule.ScopeKnown!==true||!include.length) return 'Needs evidence';
        if(exclude.includes(true)) return 'Excluded';
        if(include.includes(false)) return 'Out of scope';
        if([...include,...exclude].some(v=>v==null)) return 'Needs evidence';
        return 'In scope';
      }
      const groupStatus=x=>states.get(x.GroupId)==null?'Needs evidence':states.get(x.GroupId)?'Matched':'No match';
      const explainRule=r=>detail(text(r.Name||r.RuleId),
        descriptions([['Rule ID',r.RuleId],['Device scope',scope(r)],['All required groups',names(r.Included)],
          ['Any exclusion',names(r.Excluded)],['Parameter groups',names(r.Parameters)],['Missing references',arr(r.Unresolved).join(' · ')],...source(r)]),
        hint('Entries can depend on the user, computer and file. Check each restriction before interpreting this match.'));
      const explainGroup=g=>detail(text(g.Name||g.GroupId),
        descriptions([['Group ID',g.GroupId],['Type',g.Type],['Match mode',g.MatchType],['Device match',groupStatus(g)],...source(g)]),
        group('Policy properties',descriptions((descriptors.get(g.GroupId)||[]).map(p=>[p.Property,p.Value]))));
      const scoped=rules.map(r=>({...r,scope:scope(r)}));
      const n=k=>scoped.filter(r=>r.scope===k).length;
      summary.replaceChildren(tag(fmt(n('In scope'))+' in scope'),tag(fmt(n('Excluded'))+' excluded'),
        tag(fmt(n('Out of scope'))+' out of scope'),tag(fmt(n('Needs evidence'))+' unresolved','warn'));
      for(const grid of result.children) grid.dispose?.();
      result.replaceChildren();
      if(scoped.length) result.append(grid('Device control rules',scoped,[
        openCol('Rule',r=>r.Name||r.RuleId,explainRule),col('Device scope','scope'),col('Required groups',r=>names(r.Included)),
        col('Excluded groups',r=>names(r.Excluded)),numCol('Entries','Entries')
      ],{sub:'A device must match every required group. Any matching exclusion takes precedence. Missing properties stay unknown.',
          filters:[['Scope results',r=>r.scope]]}));
      if(groups.length) result.append(grid('Device control groups',groups,[
        openCol('Group',g=>g.Name||g.GroupId,explainGroup),col('Type','Type'),col('Mode','MatchType'),col('Device match',groupStatus),numCol('Properties','Properties')
      ],{sub:'Select a group to review its descriptors. File and identity conditions require separate evidence.'}));
    }
    const check=button('Check device scope',review,'primary');
    const clear=button('Clear properties',()=>{ for(const field of fields.values()) field.value='';review(); });
    const sources=()=>detail('Device policy sources',...arr(dc.Sources).map(s=>group(text(s.SourceFile),descriptions([
      ['SHA-256',s.SourceHash],['Documents',s.Documents],['Decoding layers',s.DecodingLayers]
    ]))));
    form.onkeydown=e=>{ if(e.key==='Enter') review(); };
    form.oninput=()=>{
      for(const grid of result.children) grid.dispose?.();
      result.replaceChildren();
      summary.replaceChildren(hint('Properties changed. Check device scope to update the matches.'));
    };
    main.append(panel(head('Device control',noticeText,button('Policy sources',sources,'','lock')),
      body(hint('Enter known device properties. This offline check compares reported descriptors only. It cannot confirm enforcement or actual access.'),
        fields.size?form:null,fields.size?el('div','actions',check,clear):null,summary,
        dc.Unparsed?notice(count(dc.Unparsed,'policy item')+(dc.Unparsed===1?' contains':' contain')+' unknown or incomplete values. Review the original policy.'):null)),result);
    review();
    if(entries.length) {
      const explainEntry=e=>detail(text(e.Action)+' · '+text(e.Rule||e.RuleId),
        descriptions([['Order in rule',e.Order],['Entry ID',e.EntryId],['Options',e.Options],['Access mask',e.AccessMask],
          ['Decoded operations',arr(e.Operations).join(', ')],['Unknown bits',e.UnknownBits],['User or group',e.Sid],
          ['Computer',e.ComputerSid],['Parameter groups',names(e.ParameterGroups)],...source(e)]));
      main.append(grid('Device control entries',entries,[
        col('Rule',r=>r.Rule||r.RuleId),numCol('Order','Order'),openCol('Action','Action',explainEntry),
        numCol('Mask','AccessMask'),col('Operations',e=>arr(e.Operations).join(', ')||(e.UnknownBits?'Unknown bits':'—')),
        col('Conditions',r=>r.Restricted?'Review':'None reported')
      ],{filters:[['Entry actions',r=>r.Action]],sub:'All reported entries in source order. Audit entries describe notifications. Select an action for identity and parameter conditions.'}));
    }
  }
