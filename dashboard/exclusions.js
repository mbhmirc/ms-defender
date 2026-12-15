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
  function validExclusionTrail(report) {
    const cab=report.CABIntelligence,h=cab.ExclusionTrail,entries=cab.ExclusionEvidence,history=cab.ChangeHistory;
    const count=x=>Number.isSafeInteger(x)&&x>=0&&x<=2147483647;
    const pos=x=>count(x)&&x>0;
    if(h?.Format!=='ExclusionTrail/1'||typeof h.Limited!=='boolean'||Object.keys(h).length!==8||
        !Array.isArray(entries)||h.EntryCount!==entries.length||!Array.isArray(h.Rows)||
        h.Rows.length>20000||h.Observations!==h.Rows.length||!count(h.PolicyItems)||h.PolicyItems>100000||
        !count(h.PolicyUnmatched)||!count(h.PolicyUnreadable)||h.PolicyUnmatched+h.PolicyUnreadable>h.PolicyItems)return false;
    if(h.Limited)return !h.Observations&&!h.PolicyItems;
    if(!h.Observations&&!h.PolicyItems||!cab.Manifest&&!report.SupportBundle||
        !Array.isArray(history)||history.length>1000)return false;
    const files=new Map(),scopes=new Map(),complete=new Set(),partial=new Set();
    const seen=new Set(),changed=new Set(),covered=new Set(),listed=new Set();
    const policies=new Set(arr(cab.SettingOrigins?.Policies).filter(x=>x.Kind==='Array').map(x=>x.SettingIndex+'/'+x.Position));
    for(const [i,s] of arr(cab.Settings).entries()) {
      if(!s||typeof s.Setting!=='string')return false;
      const type=exclusionType(s);
      if(!type)continue;
      if(Object.hasOwn(s,'ScopeInvalid')){partial.add(type);continue;}
      const scope={type,setting:s,remaining:0,slots:0,entries:new Set()};
      scopes.set(i+1,scope);
      if(s.Value==='Unavailable'){partial.add(type);continue;}
      const n=/^([0-9]{1,9}) readable, ([0-9]{1,9}) unsupported$/.exec(s.Value);
      if(typeof s.Value!=='string'||!n||/[\r\n\u2028\u2029]/.test(s.Value))return false;
      scope.remaining=+n[1];scope.slots=scope.remaining+Number(n[2]);
      (Number(n[2])?partial:complete).add(type);
    }
    let matches=0;
    for(const r of h.Rows) {
      if(!r||Object.keys(r).length!==11||!pos(r.EntryIndex))return false;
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
        slot='I/'+key+'/'+r.ItemIndex;
        if(r.Kind==='Policy overlap'){
          if(!pos(r.PolicyIndex)||!policies.has(key)||r.ItemIndex>h.PolicyItems||!scope.entries.has(r.EntryIndex))return false;
          matches++;
        } else {
          if(r.PolicyIndex!==null||r.ItemIndex>scope.slots||--scope.remaining<0)return false;
          scope.entries.add(r.EntryIndex);listed.add(r.EntryIndex);
        }
      } else {
        if(!pos(r.Line)||r.SettingIndex!==null||r.ItemIndex!==null||r.PolicyIndex!==null||r.Type==='ASR only')return false;
        slot='L/'+file+'/'+r.Line;
        const store=['Local registry','Policy registry'].includes(r.Store);
        if(r.Kind==='Registry value'){
          if(!store||r.ChangeIndex!==null||!/^(?:[^\\/]+\/)*MPRegistry\.txt$/i.test(file))return false;
        } else if(r.Kind==='MPLog mention'){
          if(r.Store!==null||r.ChangeIndex!==null||r.Type==='IpAddresses'||!/^(?:[^\\/]+\/)*MPLog(?:-.+)?\.log$/i.test(file))return false;
        } else if(['5007 old','5007 new'].includes(r.Kind)){
          if(!store||!/^(?:[^\\/]+\/)*MPOperationalEvents\.txt$/i.test(file))return false;
          if(r.ChangeIndex!==null) {
            const c=history[r.ChangeIndex-1];
            if(!pos(r.ChangeIndex)||!c||changed.has(r.ChangeIndex)||c.Source!==r.Store||c.File!==file||
                lower(c.Setting)!=='exclusions\\'+lower(r.Type)||lower(c.Field)!==r.Kind.slice(5))return false;
            changed.add(r.ChangeIndex);
          } else if(history.length!==1000)return false;
        } else return false;
      }
      if(seen.has(slot))return false;
      seen.add(slot);covered.add(r.EntryIndex);
    }
    if(h.PolicyItems!==matches+h.PolicyUnmatched+h.PolicyUnreadable||
        [...scopes.values()].some(s=>s.remaining!==0)||!validSourceMembers([...files].map(([File,Sha256])=>({File,Sha256})),report))return false;
    return entries.every((x,i)=>covered.has(i+1)&&x.Effective===(listed.has(i+1)?'Listed':
      complete.has(x.Type)&&!partial.has(x.Type)?'Not observed':'Unknown'));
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
        ['Policy position',r.PolicyIndex],['Policy label',origin(r)],['Item position',r.ItemIndex],['SHA-256',r.SourceHash]
      ]),member&&button('Inspect source member',()=>showMember(member,cab),'link','open'),
      button('Review all observations',()=>inspect(entry(r)),'link','back'));
    };
    const position=(name,key)=>col(name,key,v=>v==null?'—':fmt(v),true);
    const sourceCols=()=>[
      col('Evidence','Kind'),openCol('Member','SourceFile',source,'path'),position('Line','Line'),col('Store','Store'),
      col('Policy label',origin),col('Setting',r=>setting(r)?.Setting),position('Source record',record),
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
    if(!rows.length){main.append(notice(numbers+explainer,'info'));return;}
    main.append(grid('Exclusion sources',rows,[
      openCol('Entry',r=>entry(r).Value,r=>inspect(entry(r)),'path'),col('Type','Type'),position('Entry row','EntryIndex'),...sourceCols()
    ],{sub:numbers+explainer+' Select a member for source details.',printLimit:500,
      filters:[['Exclusion source kind',r=>r.Kind],['Entry type',r=>r.Type],['Saved policy label',origin],['Source file',r=>r.SourceFile]]}));
  }
