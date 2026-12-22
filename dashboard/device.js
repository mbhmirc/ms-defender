  function showDeviceControl(dc) {
    if(!dc) return;
    const groups=arr(dc.Groups),rules=arr(dc.Rules),entries=arr(dc.Entries),properties=arr(dc.Descriptors);
    const groupMap=new Map(groups.map(g=>[g.GroupId,g])),descriptors=new Map();
    const groupName=id=>groupMap.get(id)?.Name||text(id);
    const names=ids=>arr(ids).map(groupName).join(' · ');
    const source=x=>[['Source',x.SourceFile],['SHA-256',x.SourceHash]];
    const count=(n,label,plural=label+'s')=>fmt(n)+' '+(n===1?label:plural);
    const fields=new Map(),types=new Map(),advanced=dc.AccessModel===1;
    const collect=(kind,k)=>types.set(deviceField(kind,k),[kind,k]);
    for(const prop of properties) {
      if(!descriptors.has(prop.GroupId)) descriptors.set(prop.GroupId,[]);
      descriptors.get(prop.GroupId).push(prop);
      const kind=groupMap.get(prop.GroupId)?.Type;
      if(prop.Supported===true&&deviceTypes.get(kind)?.includes(prop.Property)&&(advanced||kind==='Device'))collect(kind,prop.Property);
    }
    if(advanced&&dc.RulesCollected)collect('Device','PrimaryId');
    if(types.has('PID')||types.has('VID'))collect('Device','VID_PID');
    const form=el('div','device-form'),standard=el('div','device-fields'),extra=el('div','device-fields'),result=el('div','device-results');
    function input(container,label,placeholder,options) {
      const field=el('input');
      field.type='text';field.autocomplete='off';field.spellcheck=false;field.maxLength=1024;
      field.setAttribute('aria-label',label);
      field.placeholder=placeholder||'Unknown';
      const wrapper=el('label','picker',label,field);
      if(options){
        const choices=el('datalist');
        choices.id='device-options-'+fields.size;
        for(const v of options){const item=el('option');item.value=v;choices.append(item);}
        field.setAttribute('list',choices.id);wrapper.append(choices);
      }
      fields.set(label,field);container.append(wrapper);
    }
    const priority=['PrimaryId','VID_PID','VID','PID','DeviceEncryptionStateId'];
    const rank=x=>priority.includes(x)?priority.indexOf(x):priority.length;
    for(const [label,[kind,k]] of [...types].sort(([a],[b])=>rank(a)-rank(b)||a.localeCompare(b))) {
      const options=deviceChoices.get(k);
      input(kind==='Device'?standard:extra,label,k==='VID_PID'?'Example · 0751_55E0':options?'Choose or enter a value':'Unknown',options);
    }
    if(advanced&&entries.some(e=>e.Sid))input(extra,'Known user or group IDs','SID or object ID');
    if(advanced&&entries.some(e=>e.ComputerSid))input(extra,'Known computer or group IDs','SID or object ID');
    if(standard.childElementCount)form.append(standard);
    if(types.has('VID_PID'))form.append(hint('Use a vendor and product pair or a USB instance path with VID and PID. Enter only known values. Separate IDs, USB hardware IDs and instance paths must agree.'));
    if(extra.childElementCount)form.append(el('details','device-conditions',el('summary','','Additional conditions'),
      hint('Use a comma or a space between verified IDs. A missing ID cannot rule out group membership. No directory lookups are made.'),extra));
    const noticeText=[count(groups.length,'group'),count(rules.length,'rule'),count(entries.length,'entry','entries'),
      count(number(dc.MissingGroups)??0,'unresolved group'),'Reported default · '+text(dc.DefaultEnforcement)].join(' · ');
    const summary=el('div','run-times device-summary');
    summary.setAttribute('aria-live','polite');
    function reset(){
      for(const grid of result.children)grid.dispose?.();
      result.replaceChildren();
    }
    const status=test=>test==null?'Needs evidence':test?'Matched':'No match';
    const entryNotes=e=>[['Order in rule',e.Order],['Entry ID',e.EntryId],['Options',e.Options],['Access mask',e.AccessMask],
      ['Decoded operations',arr(e.Operations).join(', ')],['Unknown bits',e.UnknownBits],['User or group',e.Sid],
      ['Computer',e.ComputerSid],['Condition mode',e.ConditionMode],['Parameter groups',names(e.ParameterGroups)],...source(e)];
    function review() {
      const current=deviceEvaluate(dc,Object.fromEntries([...fields].map(([key,field])=>[key,field.value])));
      const {states,tests,scoped,rights,trace,conditions}=current;
      const groupStatus=x=>status(states.get(x.GroupId));
      const explainRule=r=>detail(text(r.Name||r.RuleId),
        descriptions([['Rule ID',r.RuleId],['Device scope',r.scope],['All required groups',names(r.Included)],
          ['Any exclusion',names(r.Excluded)],['Parameter groups',names(r.Parameters)],['Missing references',arr(r.Unresolved).join(' · ')],...source(r)]),
        hint('Entries can depend on the user, computer and file. Check each restriction before interpreting this match.'));
      const explainGroup=g=>detail(text(g.Name||g.GroupId),
        descriptions([['Group ID',g.GroupId],['Type',g.Type],['Match mode',g.MatchType],['Group match',groupStatus(g)],...source(g)]),
        group('Policy properties',descriptions((descriptors.get(g.GroupId)||[]).map(p=>[p.Property+' · '+status(tests.get(p)),p.Value]))));
      const n=k=>scoped.filter(r=>r.scope===k).length;
      summary.replaceChildren(tag(fmt(n('In scope'))+' in scope'),tag(fmt(n('Excluded'))+' excluded'),
        tag(fmt(n('Out of scope'))+' out of scope'),tag(fmt(n('Needs evidence'))+' unresolved','warn'));
      if(current.usb.invalid)summary.append(notice('Check the USB identifiers. Conflicting or invalid values leave vendor and product matches unresolved.'));
      reset();
      if(rights.length){
        const decisionStyle=v=>['Needs evidence','Conflicting rules','No default'].includes(v)?tag(v,'warn'):tag(v);
        const title=x=>text(x.rule.Name||x.rule.RuleId)+' · '+fmt(x.e.Order)+' · '+text(x.e.Action);
        const explainTrace=x=>detail(title(x),descriptions([['Operation',x.operation],['Rule ID',x.rule.RuleId],['Scope',x.rule.scope],
          ['Evaluation',x.evaluation],['Conditions',x.detail],['Audit',x.audit],...entryNotes(x.e)]));
        const explainAccess=x=>{
          const applicable=x.entries.filter(t=>!['Excluded','Out of scope','Not applicable'].includes(t.evaluation));
          detail(x.operation+' · '+x.decision,descriptions([['Access bit',x.bit],['Basis',x.basis],['Audit options',x.audit],
            ['Reported default',dc.DefaultEnforcement],['First matches',x.first],['Conditional entries',x.uncertain]]),
            hint('Entries are ordered within a rule. Across rules, a conflict remains unresolved. The trace below includes conditions and later entries.'),
            ...applicable.slice(0,40).map(row=>group(title(row),descriptions([['Evaluation',row.evaluation],
              ['Conditions',row.detail],['Audit',row.audit],['Entry ID',row.e.EntryId]]))),
            applicable.length>40?hint('Showing 40 entries. Filter Device entry evaluation for the complete list.'):null);
        };
        result.append(grid('Access by operation',rights,[
          openCol('Operation','operation',explainAccess),col('Policy result','decision',decisionStyle),
          col('Basis','basis'),col('Audit options','audit'),numCol('First matches','first'),numCol('Conditional','uncertain')
        ],{sub:'Select an operation for its evidence. Each access bit is checked separately. Intune can evaluate rules in any order. Audit options describe intent only.',
            filters:[['Policy result filter',x=>x.decision]]}));
        if(trace.length)result.append(grid('Device entry evaluation',trace,[
          col('Operation','operation'),openCol('Rule',x=>x.rule.Name||x.rule.RuleId,explainTrace),numCol('Order',x=>x.e.Order),
          col('Action',x=>x.e.Action),col('Evaluation','evaluation'),col('Scope',x=>x.rule.scope),col('Audit','audit'),
          col('Conditions','detail'),col('Entry ID',x=>x.e.EntryId),col('SHA-256',x=>x.e.SourceHash)
        ],{sub:'Follow each bit in rule order. A later entry cannot override an earlier matching enforcement entry in that rule. The CSV omits your typed values.',
            filters:[['Evaluated operation',x=>x.operation],['Entry result',x=>x.evaluation]]}));
      }
      if(scoped.length) result.append(grid('Device control rules',scoped,[
        openCol('Rule',r=>r.Name||r.RuleId,explainRule),col('Device scope','scope'),col('Required groups',r=>names(r.Included)),
        col('Excluded groups',r=>names(r.Excluded)),numCol('Entries','Entries')
      ],{sub:'A device must match every required group. Any matching exclusion takes precedence. Missing properties stay unknown.',
          filters:[['Scope results',r=>r.scope]]}));
      if(groups.length) result.append(grid('Device control groups',groups,[
        openCol('Group',g=>g.Name||g.GroupId,explainGroup),col('Type','Type'),col('Mode','MatchType'),col('Group match',groupStatus),numCol('Properties','Properties')
      ],{sub:'Select a group to review each property and its match. File, network, VPN and print groups are conditions on entries.'}));
      if(advanced&&dc.Conditions.length)result.append(grid('Device entry conditions',dc.Conditions,[
        col('Type','Type'),col('Mode','MatchType'),col('Groups',c=>names(c.GroupIds)),col('Result',c=>status(conditions.get(c))),
        numCol('Order','Order'),col('Entry ID','EntryId')
      ],{sub:'A group match alone does not establish that the entry applies. Select an operation above to review all requirements.'}));
    }
    const check=button('Check device scope',review,'primary');
    const clear=button('Clear properties',()=>{ for(const field of fields.values()) field.value='';review(); });
    const sources=()=>detail('Device policy sources',...arr(dc.Sources).map(s=>group(text(s.SourceFile),descriptions([
      ['SHA-256',s.SourceHash],['Documents',s.Documents],['Decoding layers',s.DecodingLayers],
      ['Reported default',s.DefaultConflict?'Conflicting or incomplete':s.ReportedDefault],['Rules',s.RuleCount],['Groups',s.GroupCount]
    ]))));
    form.onkeydown=e=>{ if(e.key==='Enter'&&e.target.tagName==='INPUT') review(); };
    form.oninput=()=>{
      reset();
      summary.replaceChildren(hint('Properties changed. Check device scope to update the matches.'));
    };
    main.append(panel(head('Device control',noticeText,button('Policy sources',sources,'','lock')),
      body(hint('Enter known properties for one hypothetical request. Choose a device type in PrimaryId to review applicable operations. This offline model cannot confirm enforcement or actual access.'),
        fields.size?form:null,fields.size?el('div','actions',check,clear):null,summary,
        !advanced?notice('Reimport the source policy to review individual access rights and conditions.','info'):null,
        dc.Unparsed?notice(count(dc.Unparsed,'policy item')+(dc.Unparsed===1?' contains':' contain')+' unknown or incomplete values. Review the original policy.'):null)),result);
    review();
    if(entries.length) {
      const explainEntry=e=>detail(text(e.Action)+' · '+text(e.Rule||e.RuleId),descriptions(entryNotes(e)));
      main.append(grid('Device control entries',entries,[
        col('Rule',r=>r.Rule||r.RuleId),numCol('Order','Order'),openCol('Action','Action',explainEntry),
        numCol('Mask','AccessMask'),col('Operations',e=>arr(e.Operations).join(', ')||(e.UnknownBits?'Unknown bits':'—')),
        col('Conditions',r=>r.EntryKnown===false?'Incomplete':r.Restricted?'Review':'None reported')
      ],{filters:[['Entry actions',r=>r.Action]],sub:'All reported entries in source order. Audit entries describe notifications. Select an action for identity and parameter conditions.'}));
    }
  }
