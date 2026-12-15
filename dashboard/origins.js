  function settingNumber(key,token,parents) {
    if(parents[1]!=='cabintelligence')return true;
    if(['settingorigins','exclusiontrail','changesources','changehistory','policysummary'].includes(parents[2]))return /^\d+$/.test(token);
    if(parents[2]!=='settings'||key!=='value')return true;
    const value=Number(token);
    if(!Number.isFinite(value)||Math.abs(value)>Number.MAX_SAFE_INTEGER)return false;
    if(!Number.isInteger(value))return true;
    const [digits,exp]=token.replace(/^-/,'').toLowerCase().split('e'),parts=digits.split('.');
    const power=Number(exp||0);
    if(!Number.isInteger(power)||Math.abs(power)>1000)return false;
    const significant=parts.join('').replace(/^0+/,'');
    if(!significant)return true;
    const places=power-(parts[1]?.length||0);
    return places>=0||significant.length> -places&&/^0+$/.test(significant.slice(places));
  }
  function validSettingScopes(h,settings,literal) {
    const groups=new Map();
    const signature=v=>typeof v==='number'||typeof v==='boolean'||literal(v)?v:null;
    const word=s=>typeof s==='string'||s===null;
    for(const s of settings) {
      if(s?.File!==h.File||s.SourceHash!==h.Sha256||typeof s.Setting!=='string'||!s.Setting.trim()||typeof s.Source!=='string'||
        !word(s.Key)||!word(s.CSP)||Object.hasOwn(s,'ScopeInvalid')&&s.ScopeInvalid!==true||
        !(word(s.Value)||typeof s.Value==='boolean'||Number.isFinite(s.Value)&&Math.abs(s.Value)<=Number.MAX_SAFE_INTEGER))return false;
      const name=s.Setting.toLowerCase(),scope=JSON.stringify([(s.Key||'').toLowerCase(),(s.CSP||'').toLowerCase()]);
      if(!groups.has(name))groups.set(name,{values:new Map()});
      const g=groups.get(name),v=signature(s.Value);
      if(g.values.has(scope)&&g.values.get(scope)!==v)g.conflict=true;
      if(s.ScopeInvalid)g.invalid=true;
      g.values.set(scope,v);
    }
    return settings.every(s=>{
      const g=groups.get(s.Setting.toLowerCase());
      return s.Projection===(g.invalid?'Invalid scope':g.conflict?'Conflict':g.values.size>1?'Multiple scopes':
        signature(s.Value)===null?'Detail only':'Scalar');
    });
  }
  function validSettingOrigins(report) {
    const cab=report.CABIntelligence,h=cab?.SettingOrigins,settings=cab?.Settings;
    const valid=(v,re)=>typeof v==='string'&&v.length<=128&&re.test(v)&&!/[\r\n\u2028\u2029]/.test(v);
    const identifier=v=>valid(v,/^[A-Za-z][A-Za-z0-9_.-]{0,127}$/);
    const origin=v=>v===null||v==='Withheld'||valid(v,/^Origin_[A-Za-z0-9_]{1,80}$/);
    const literal=v=>valid(v,/^(?:true|false|-?[0-9]{1,14}|0x[0-9a-f]{1,16})$/i);
    const position=v=>Number.isSafeInteger(v)&&v>=0;
    const list=(state,n)=>position(n)&&(state==='List'||n===0&&['Absent','Invalid'].includes(state));
    if(h?.Format!=='SettingOrigins/1'||typeof h.Limited!=='boolean'||!position(h.InputCount)||
      !Array.isArray(settings)||!settings.length||h.InputCount<settings.length||
      !Array.isArray(h.Rows)||h.Rows.length>4096||!Array.isArray(h.Policies)||h.Policies.length>12000||
      !Array.isArray(h.Trace)||h.Trace.length>24000||typeof h.File!=='string'||h.File.length>1024||
      !/^(?:[^\\/\x00-\x1f]+\/)*MPSupportEffectiveConfig\.json$/i.test(h.File)||/[\r\n\u2028\u2029]/.test(h.File)||
      !valid(h.Sha256,/^[a-f0-9]{64}$/i)||(!cab.Manifest&&!report.SupportBundle)||!validSourceMembers([h],report))return false;
    if(Object.keys(h).length!==8||!validSettingScopes(h,settings,literal))return false;
    if(h.Limited)return !h.Rows.length&&!h.Policies.length&&!h.Trace.length;
    if(h.InputCount>4096||h.Rows.length!==settings.length)return false;
    const names=new Map();
    for(const [i,s] of settings.entries()) {
      for(const field of [s.Setting,s.CSP]) {
        if(!identifier(field))continue;
        const key=field.toLowerCase();
        names.set(key,names.has(key)&&names.get(key)!==i+1?0:i+1);
      }
    }
    const compare=(s,p)=>{
      if(!['Scalar','Multiple scopes','Conflict'].includes(s.Projection)||p.Value===null)return 'Not comparable';
      const kind=typeof s.Value==='boolean'?'Boolean':Number.isSafeInteger(s.Value)?'Integer':literal(s.Value)?'Literal':null;
      return kind===p.Kind?(String(s.Value)===p.Value?'Same':'Different'):'Not comparable';
    };
    const policy=p=>{
      if(Object.keys(p).length!==7||!origin(p.Origin)||typeof p.ProcessField!=='boolean')return false;
      if(p.Kind==='Integer')return valid(p.Value,/^(?:0|-?[1-9][0-9]{0,15})$/)&&Number.isSafeInteger(Number(p.Value));
      if(p.Kind==='Literal')return literal(p.Value);
      if(p.Kind==='Boolean')return ['true','false'].includes(p.Value);
      return p.Value===null&&['Text omitted','Array','Unsupported','Unavailable'].includes(p.Kind);
    };
    let record=0,pi=0,ti=0;
    for(const [i,row] of h.Rows.entries()) {
      const s=settings[i];
      if(row?.SettingIndex!==i+1||Object.keys(row).length!==14||!position(row.Record)||row.Record<=record||row.Record>h.InputCount||!origin(row.Origin)||
        !['True','False','Absent','Invalid'].includes(row.MdmFlip)||!list(row.PoliciesState,row.PolicyCount)||
        !list(row.TraceState,row.TraceCount)||row.PolicyCount>h.Policies.length-pi||row.TraceCount>h.Trace.length-ti)return false;
      record=row.Record;
      const match=!row.Origin||row.Origin==='Withheld'||!s.Source.trim()||s.Source==='Unknown'?'Unavailable':row.Origin===s.Source?'Same':'Different';
      if(row.OriginMatch!==match)return false;
      if(row.Impact===null) {
        if(!['Absent','Unresolved'].includes(row.ImpactState)||row.ImpactIndex!==null)return false;
      } else {
        const id=identifier(row.Impact)?names.get(row.Impact.toLowerCase()):undefined;
        if(id===undefined||row.ImpactIndex!==(id||null)||
          row.ImpactState!==(id===0?'Ambiguous':id===i+1?'Self reference':'Linked'))return false;
      }
      let compared=0,different=0;
      for(let j=1;j<=row.PolicyCount;j++) {
        const p=h.Policies[pi++];
        if(p?.SettingIndex!==i+1||p.Position!==j||!policy(p)||p.Value!==null&&exclusionType(s)||compare(s,p)!==p.Comparison)return false;
        if(p.Comparison!=='Not comparable')compared++;
        if(p.Comparison==='Different')different++;
      }
      if(row.Compared!==compared||row.Different!==different)return false;
      for(let j=1;j<=row.TraceCount;j++) {
        const t=h.Trace[ti++];
        if(t?.SettingIndex!==i+1||Object.keys(t).length!==3||t.Position!==j||
          !(t.Token==='Withheld'||valid(t.Token,/^(?:Origin|Flag|Info)_[A-Za-z0-9_]{1,80}$/)))return false;
      }
    }
    return pi===h.Policies.length&&ti===h.Trace.length;
  }

  function showSettingOrigins(report) {
    const cab=report.CABIntelligence,h=cab.SettingOrigins,settings=cab.Settings,rows=h.Rows;
    if(h.Limited) {
      main.append(notice('This configuration exceeded the setting, policy or trace limit. Nested details were withheld. Review the saved source separately.'));
      return;
    }
    const setting=x=>settings[x.SettingIndex-1],name=x=>setting(x).Setting;
    const different=h.Policies.filter(x=>x.Comparison==='Different').length;
    const compared=h.Policies.filter(x=>x.Comparison!=='Not comparable').length;
    const linked=rows.filter(x=>x.ImpactState==='Linked').length;
    const refs=rows.filter(x=>x.ImpactState!=='Absent').length;
    const mismatches=rows.filter(x=>x.OriginMatch==='Different').length;
    main.append(el('div','metrics',
      kpi('Settings',fmt(rows.length),fmt(h.InputCount)+' source records','origins'),
      kpi('Policy values',fmt(h.Policies.length),fmt(compared)+' comparable entries','registry'),
      kpi('Different values',fmt(different),fmt(rows.filter(x=>x.Different).length)+' settings affected','compare',different?'warn':'ok'),
      kpi('Linked references',fmt(linked),fmt(refs)+' impactedBy fields','diagnostics')));
    main.append(notice('These are saved fields from MPSupportEffectiveConfig.json. A matching value or origin label cannot prove which administrator, policy or assignment supplied a setting. No settings are changed.','info'));
    if(mismatches)main.append(notice(fmt(mismatches)+' settings have different org and configuredBy labels. Review both in the source table.'));
    const check=x=>x==='Different'?tag(x,'warn'):x==='Same'?tag(x,'ok'):text(x);
    const inspect=x=>{
      const row=rows[x.SettingIndex-1],s=setting(row),reference=rows[row.ImpactIndex-1];
      const policies=h.Policies.filter(q=>q.SettingIndex===row.SettingIndex);
      const tokens=h.Trace.filter(q=>q.SettingIndex===row.SettingIndex);
      const policyPairs=policies.slice(0,20).map(p=>['#'+p.Position+' · '+(p.Origin||'No origin'),
        (p.Value??p.Kind)+' · '+p.Comparison+(p.ProcessField?' · proc field present':'')]);
      const tracePairs=tokens.slice(0,20).map(t=>['#'+t.Position,t.Token]);
      const body=[
        group('Effective configuration',descriptions([['Reported value',s.Value],['Scope',s.Projection],['Key',s.Key],['Policy field',s.CSP],
          ['configuredBy',s.Source],['org',row.Origin],['Label comparison',row.OriginMatch],['mdmFlipValue',row.MdmFlip]])),
        group('Recorded reference',descriptions([['impactedBy',row.Impact],['Reference',row.ImpactState],['Setting row',row.ImpactIndex],
          ['Referenced setting',reference?name(reference):null]]),
          row.ImpactState==='Linked'?button('Open referenced setting',()=>inspect(reference),'','origins'):null),
        group('Policy entries ('+fmt(policies.length)+')',policyPairs.length?descriptions(policyPairs):hint(row.PoliciesState==='List'?'Empty list':row.PoliciesState),
          policies.length>20?hint('First 20 entries shown. Use Recorded policy values for the full list.'):null),
        group('Trace labels ('+fmt(tokens.length)+')',tracePairs.length?descriptions(tracePairs):hint(row.TraceState==='List'?'Empty list':row.TraceState),
          tokens.length>20?hint('First 20 labels shown. Use Configuration trace for the full list.'):null),
        group('Source record',descriptions([['Member',h.File],['SHA-256',h.Sha256],['Source position',row.Record],['Setting row',row.SettingIndex]]))
      ];
      detail(s.Setting+' · row '+row.SettingIndex,...body);
    };
    const summary=x=>x.Different?'Has differences':!x.Compared?'No comparable entries':
      x.Compared===x.PolicyCount?'All agree':'Comparable entries agree';
    const settingCols=()=>[numCol('Setting row','SettingIndex'),openCol('Setting',name,inspect)];
    main.append(grid('Reported setting sources',rows,[
      ...settingCols(),col('Setting value',x=>setting(x).Value),col('Scope',x=>setting(x).Projection),col('configuredBy',x=>setting(x).Source),col('org','Origin'),
      col('Label comparison','OriginMatch',check),numCol('Policies','PolicyCount'),numCol('Compared','Compared'),numCol('Different','Different'),
      col('impactedBy','Impact'),col('Reference','ImpactState'),numCol('Referenced row','ImpactIndex'),col('mdmFlipValue','MdmFlip'),
      numCol('Labels','TraceCount'),col('pol field','PoliciesState'),col('tr field','TraceState'),numCol('Source position','Record'),
      col('Key',x=>setting(x).Key),col('Policy field',x=>setting(x).CSP)
    ],{filters:[['Label comparison',x=>x.OriginMatch],['Recorded origin',x=>x.Origin],['Policy summary',summary],['Reference state',x=>x.ImpactState]],
      sub:'Select a setting for its scope, source digest and ordered details. References match a setting name or policy field in this file. Multiple matches remain unresolved.'}));
    if(h.Policies.length)main.append(grid('Recorded policy values',h.Policies,[
      ...settingCols(),numCol('Position','Position'),col('Policy origin','Origin'),col('Recorded value','Value'),col('Value type','Kind'),
      col('Setting value',x=>setting(x).Value),col('Result','Comparison',check),col('Scope',x=>setting(x).Projection),col('proc field',x=>x.ProcessField?'Present':'Absent'),
      col('Configured by',x=>setting(x).Source),col('Key',x=>setting(x).Key)
    ],{filters:[['Policy result',x=>x.Comparison],['Policy origin',x=>x.Origin],['Policy value type',x=>x.Kind]],
      sub:'Each row is one pol entry. The comparison uses safe scalar values of the same type from the same record. Values are shown as recorded. Conflicting or scoped values remain outside the protection summary. Process details and other free text stay out of this table.'}));
    const token=x=>x.Token.split('_')[0];
    if(h.Trace.length)main.append(grid('Configuration trace',h.Trace,[
      ...settingCols(),numCol('Position','Position'),col('Label type',token),col('Recorded label','Token')
    ],{filters:[['Trace label type',token]],sub:'The tr field preserves label order and repeats. Unsupported entries are marked Withheld. Order alone cannot establish priority.'}));
  }
