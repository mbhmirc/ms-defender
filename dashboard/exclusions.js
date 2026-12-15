  function exclusionType(s) {
    const types=['Paths','Processes','Extensions','IpAddresses','ASR only'];
    for(const label of [s.CSP,s.Setting]){
      switch(lower(label)){
        case 'excludedpaths':case 'exclusionpath':return types[0];
        case 'excludedprocesses':case 'exclusionprocess':return types[1];
        case 'excludedextensions':case 'exclusionextension':return types[2];
        case 'excludedipaddresses':case 'exclusionipaddress':return types[3];
        case 'attacksurfacereductiononlyexclusions':return types[4];
      }
    }
    if(/(^|\\)exclusions$/i.test(s.Key))return types.slice(0,4).find(x=>lower(x)===lower(s.Setting));
  }
  function exclusionAssessment(e,rows,settings,complete) {
    const labels=[],lists=[],stores=[],history=[],files=[];
    const add=(a,x)=>{if(x&&!a.some(v=>lower(v)===lower(x)))a.push(x);};
    for(const r of rows){
      if(r.Kind==='Policy overlap')continue;
      add(files,r.Kind==='MPLog mention'?'MPLog':r.SourceFile);
      if(r.Kind==='Effective list') {
        add(lists,settings[r.SettingIndex-1].Source);
        add(labels,r.EntryLabel);
      }else if(r.Kind==='Registry value')add(stores,r.Store);
      else if(r.Kind==='MPLog mention')add(history,r.Kind);
      else add(history,(r.Kind==='5007 new'?'5007 New':'5007 Old')+' value ('+r.Store+')');
    }
    const list=lists.join(', '),sources=[...labels,...stores];
    return e.Effective===(lists.length?'Listed':complete?'Not observed':'Unknown')&&
      e.Assessment===(labels.length>1?'Multiple entry labels':labels.length?'Entry label':
        stores.length>1?'Multiple stores':stores.length?'Registry evidence':lists.length?'List only':'Historical only')&&
      e.ListConfiguredBy===list&&e.EntryConfiguredBy===labels.join(', ')&&e.RegistryStores===stores.join(', ')&&
      e.HistoricalEvidence===history.join(', ')&&e.Locations===files.join(', ')&&
      e.Sources===(sources.length?sources.join(', '):list?'List - '+list:'Unknown');
  }
  function validExclusionTrail(report) {
    const cab=report.CABIntelligence,h=cab.ExclusionTrail,entries=cab.ExclusionEvidence,history=cab.ChangeHistory;
    const count=x=>Number.isSafeInteger(x)&&x>=0&&x<=2147483647;
    const pos=x=>count(x)&&x>0;
    if(h?.Format!=='ExclusionTrail/1'||typeof h.Limited!=='boolean'||Object.keys(h).length!==9||
        !Array.isArray(h.Lists)||h.Lists.length>12000||
        !Array.isArray(entries)||h.EntryCount!==entries.length||!Array.isArray(h.Rows)||
        h.Rows.length>20000||h.Observations!==h.Rows.length||!count(h.PolicyItems)||h.PolicyItems>100000||
        !count(h.PolicyUnmatched)||!count(h.PolicyUnreadable)||h.PolicyUnmatched+h.PolicyUnreadable>h.PolicyItems)return false;
    if(h.Limited)return !h.Observations&&!h.PolicyItems&&!h.Lists.length;
    if(!h.Observations&&!h.PolicyItems||!cab.Manifest&&!report.SupportBundle||
        !Array.isArray(history)||history.length>20000)return false;
    const files=new Map(),scopes=new Map(),complete=new Set(),partial=new Set();
    const seen=new Map(),changed=new Set(),covered=new Map(),policies=new Map(),bytes=new Map();
    for(const [i,s] of arr(cab.Settings).entries()) {
      if(!s||typeof s.Setting!=='string')return false;
      const type=exclusionType(s);
      if(!type)continue;
      if(Object.hasOwn(s,'ScopeInvalid')){partial.add(type);continue;}
      if(typeof s.Source!=='string'||!s.Source.trim())return false;
      const scope={type,setting:s,remaining:0,slots:0,entries:new Set()};
      scopes.set(i+1,scope);
      if(s.Value==='Unavailable'){partial.add(type);continue;}
      const n=/^([0-9]{1,9}) readable, ([0-9]{1,9}) unsupported$/.exec(s.Value);
      if(typeof s.Value!=='string'||!n||/[\r\n\u2028\u2029]/.test(s.Value))return false;
      scope.remaining=+n[1];scope.slots=scope.remaining+Number(n[2]);
      (Number(n[2])?partial:complete).add(type);
    }
    let total=0,hidden=0,missing=0;
    for(const policy of arr(cab.SettingOrigins?.Policies)){
      if(policy.Kind!=='Array'||!scopes.has(policy.SettingIndex))continue;
      const l=h.Lists[policies.size];
      if(!l||Object.keys(l).length!==6||l.SettingIndex!==policy.SettingIndex||l.PolicyIndex!==policy.Position||
          !count(l.Items)||!count(l.Matched)||!count(l.Unmatched)||!count(l.Unreadable)||
          l.Items!==l.Matched+l.Unmatched+l.Unreadable)return false;
      policies.set(l.SettingIndex+'/'+l.PolicyIndex,{items:l.Items,remaining:l.Matched});
      total+=l.Items;hidden+=l.Unreadable;missing+=l.Unmatched;
    }
    if(policies.size!==h.Lists.length||h.PolicyItems!==total||
        hidden!==h.PolicyUnreadable||missing!==h.PolicyUnmatched)return false;
    for(const table of [cab.Manifest,report.SupportBundle]) {
      if(!table)continue;
      for(const row of arr(table.Files)) {
        if(!row||!Number.isSafeInteger(row.Bytes)||row.Bytes<0||bytes.has(row.File)&&bytes.get(row.File)!==row.Bytes)return false;
        bytes.set(row.File,row.Bytes);
      }
    }
    for(const r of h.Rows) {
      if(!r||Object.keys(r).length!==12||!pos(r.EntryIndex))return false;
      const e=entries[r.EntryIndex-1],file=r.SourceFile;
      if(!e||typeof e.Value!=='string'||!e.Value.trim()||e.Type!==r.Type||
          !['Paths','Processes','Extensions','IpAddresses','ASR only'].includes(r.Type)||
          typeof file!=='string'||file.length>1024||/[\0-\x1f\u2028\u2029]/.test(file)||
          typeof r.SourceHash!=='string'||r.SourceHash.length!==64||!/^[a-f0-9]{64}$/i.test(r.SourceHash)||
          files.has(file)&&files.get(file)!==r.SourceHash)return false;
      files.set(file,r.SourceHash);
      let slot;
      if(['Effective list','Policy overlap'].includes(r.Kind)) {
        const scope=scopes.get(r.SettingIndex),key=r.SettingIndex+'/'+(r.PolicyIndex??'');
        if(!scope||r.Line!==null||r.Store!==null||r.ChangeIndex!==null||!pos(r.ItemIndex)||
            scope.type!==r.Type||scope.setting.File!==file||scope.setting.SourceHash!==r.SourceHash||
            !/^(?:[^\\/]+\/)*MPSupportEffectiveConfig\.json$/i.test(file))return false;
        slot='I/'+key;
        if(r.Kind==='Policy overlap'){
          const list=policies.get(key);
          if(!pos(r.PolicyIndex)||!list||r.ItemIndex>list.items||!scope.entries.has(r.EntryIndex)||--list.remaining<0)return false;
        } else {
          if(r.PolicyIndex!==null||r.ItemIndex>scope.slots||--scope.remaining<0)return false;
          scope.entries.add(r.EntryIndex);
        }
      } else {
        if(!pos(r.Line)||r.SettingIndex!==null||r.ItemIndex!==null||r.PolicyIndex!==null||r.Type==='ASR only')return false;
        if(!bytes.has(file)||r.Line>bytes.get(file))return false;
        slot='L/'+file;
        const store=['Local registry','Policy registry'].includes(r.Store);
        if(r.Kind==='Registry value'){
          if(!store||r.ChangeIndex!==null||!/^(?:[^\\/]+\/)*MPRegistry\.txt$/i.test(file))return false;
        } else if(r.Kind==='MPLog mention'){
          if(r.Store!==null||r.ChangeIndex!==null||r.Type==='IpAddresses'||!/^(?:[^\\/]+\/)*MPLog(?:-.+)?\.log$/i.test(file))return false;
        } else if(['5007 old','5007 new'].includes(r.Kind)){
          if(!store||!/^(?:[^\\/]+\/)*MPOperationalEvents\.txt(?:\.bak)?$/i.test(file))return false;
          if(r.ChangeIndex!==null) {
            const c=history[r.ChangeIndex-1];
            if(!pos(r.ChangeIndex)||!c||changed.has(r.ChangeIndex)||c.Line!==r.Line||c.Source!==r.Store||c.File!==file||
                lower(c.Setting)!=='exclusions\\'+lower(r.Type)||lower(c.Field)!==r.Kind.slice(5))return false;
            changed.add(r.ChangeIndex);
          } else return false;
        } else return false;
      }
      const position=r.Line??r.ItemIndex;
      if((seen.get(slot)||0)>=position||r.EntryLabel!==null&&(r.Kind!=='Effective list'||typeof r.EntryLabel!=='string'||
          !r.EntryLabel.trim()||r.EntryLabel.length>256||/[\0\r\n]/.test(r.EntryLabel)))return false;
      seen.set(slot,position);
      if(!covered.has(r.EntryIndex))covered.set(r.EntryIndex,[]);
      covered.get(r.EntryIndex).push(r);
    }
    if(history.some((c,i)=>!c||/^Exclusions\\(?:Paths|Processes|Extensions|IpAddresses)$/i.test(c.Setting)&&!changed.has(i+1))||
        [...policies.values()].some(list=>list.remaining!==0)||[...scopes.values()].some(s=>s.remaining!==0)||
        !validSourceMembers([...files].map(([File,Sha256])=>({File,Sha256})),report))return false;
    return entries.every((x,i)=>covered.has(i+1)&&
      exclusionAssessment(x,covered.get(i+1),cab.Settings,complete.has(x.Type)&&!partial.has(x.Type)));
  }
  function showOrigins(cab) {
    const entries=arr(cab?.ExclusionEvidence),trail=cab?.ExclusionTrail,rows=arr(trail?.Rows);
    if(!entries.length&&!trail)return;
    const entry=r=>entries[r.EntryIndex-1],policies=new Map(),byEntry=new Map();
    const policy=r=>policies.get(r.SettingIndex+'/'+r.PolicyIndex);
    const origin=r=>policy(r)?.Origin,setting=r=>cab.Settings?.[r.SettingIndex-1];
    const record=r=>cab.SettingOrigins?.Rows?.[r.SettingIndex-1]?.Record;
    const history=r=>cab.ChangeHistory?.[r.ChangeIndex-1];
    for(const p of arr(cab.SettingOrigins?.Policies))policies.set(p.SettingIndex+'/'+p.Position,p);
    for(const r of rows){
      const e=entry(r);
      if(!byEntry.has(e))byEntry.set(e,[]);
      byEntry.get(e).push(r);
    }
    const source=r=>{
      const member=arr(cab.Manifest?.Files).find(f=>f.File===r.SourceFile);
      detail(text(r.SourceFile),descriptions([
        ['Entry',entry(r).Value],['Type',r.Type],['Evidence',r.Kind],['Line',r.Line],['Store',r.Store],
        ['Change row',r.ChangeIndex],['Time as recorded',history(r)?.Timestamp],['Setting row',r.SettingIndex],
        ['Setting',setting(r)?.Setting],['Source record',record(r)],['List label',setting(r)?.Source],
        ['Entry label',r.EntryLabel],['Policy position',r.PolicyIndex],['Policy label',origin(r)],['Item position',r.ItemIndex],['SHA-256',r.SourceHash]
      ]),member&&button('Inspect source member',()=>showMember(member,cab),'link','open'),
      button('Review all observations',()=>inspect(entry(r)),'link','back'));
    };
    const position=(name,key)=>col(name,key,v=>v==null?'—':fmt(v),true);
    const sourceCols=()=>[
      col('Evidence','Kind'),openCol('Member','SourceFile',source,'path'),position('Line','Line'),col('Store','Store'),
      col('Policy label',origin),col('Entry label','EntryLabel'),col('Setting',r=>setting(r)?.Setting),position('Source record',record),
      position('Setting row','SettingIndex'),position('Policy position','PolicyIndex'),position('Item position','ItemIndex'),
      position('Change row','ChangeIndex'),col('Time as recorded',r=>history(r)?.Timestamp),
      col('SHA-256','SourceHash',v=>v.slice(0,12)+'…')
    ];
    const inspect=e=>{
      const found=byEntry.get(e);
      detail(text(e.Value),descriptions(Object.entries(e)),
        found&&grid('Entry observations',found,sourceCols(),{skipPrint:true,
          sub:fmt(found.length)+(found.length===1?' observation':' observations')+'. Select a member for its full digest and source positions.'}));
    };
    if(entries.length)main.append(grid('Exclusion provenance',entries,[col('Type','Type'),openCol('Entry','Value',inspect,'path'),
      col('Source evidence','Sources'),col('Effective list','Effective'),col('Evidence','Assessment'),col('Locations','Locations'),
      ...(rows.length?[numCol('Observations',e=>byEntry.get(e).length)]:[])],
      {sub:'A store identifies where an entry was seen. It cannot prove who set it or whether a particular scan was skipped. Select an entry to inspect the evidence.',
      filters:[['Types',r=>r.Type],['Evidence states',r=>r.Assessment],['Sources',r=>r.Sources]],printLimit:500}));
    if(!trail)return;
    if(trail.Limited){
      main.append(notice('The source detail limit was reached. Individual positions and policy counts have been withheld.'));
      return;
    }
    const numbers=trail.PolicyItems?fmt(trail.PolicyItems)+' nested policy items. '+
      fmt(trail.PolicyItems-trail.PolicyUnmatched-trail.PolicyUnreadable)+' matched the same effective list, '+
      fmt(trail.PolicyUnmatched)+' were absent from its readable entries and '+fmt(trail.PolicyUnreadable)+' were unreadable. ':'';
    const explainer='Policy overlap shows a matching item in the same setting. It does not establish ownership. Positions start at one and preserve repeats.';
    if(trail.Lists.length)main.append(grid('Exclusion policy lists',trail.Lists,[
      numCol('Setting row','SettingIndex'),col('Setting',r=>setting(r)?.Setting),numCol('Policy position','PolicyIndex'),col('Policy label',origin),
      numCol('Items','Items'),numCol('Matched','Matched'),numCol('Unmatched','Unmatched'),numCol('Unreadable','Unreadable')
    ],{sub:numbers+explainer,printLimit:500,filters:[['Policy list setting',r=>setting(r)?.Setting]]}));
    if(!rows.length)return;
    main.append(grid('Exclusion sources',rows,[
      openCol('Entry',r=>entry(r).Value,r=>inspect(entry(r)),'path'),col('Type','Type'),position('Entry row','EntryIndex'),...sourceCols()
    ],{sub:'Select an entry for its observations or select a member for its full digest and source positions.',printLimit:500,
      filters:[['Exclusion source kind',r=>r.Kind],['Entry type',r=>r.Type],['Saved policy label',origin],['Source file',r=>r.SourceFile]]}));
  }
