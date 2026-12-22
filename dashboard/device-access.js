  // Evaluate supplied Windows descriptors only. No account, device or
  // network lookups. Null records absence or unsupported evidence.
  const deviceRights=['Disk read','Disk write','Disk execute','File read','File write','File execute','Print'];
  const deviceModes=['MatchAny','MatchAll','MatchExcludeAny','MatchExcludeAll'];
  const deviceTypes=new Map([
    ['Device',['PrimaryId','VID_PID','VID','PID','DeviceEncryptionStateId','InstancePathId','HardwareId','SerialNumberId',
      'DeviceId','FriendlyNameId','BusId','PrinterConnectionId']],
    ['Network',['NameId','NetworkCategoryId','NetworkDomainId']],
    ['VPNConnection',['NameId','VPNConnectionStatusId','VPNServerAddressId','VPNDnsSuffixId']],
    ['File',['PathId']],['PrintJob',['PrintOutputFileNameId','PrintDocumentNameId']]
  ]);
  const deviceChoices=new Map([
    ['PrimaryId',['RemovableMediaDevices','CdRomDevices','WpdDevices','PrinterDevices']],
    ['DeviceEncryptionStateId',['Plain','BitlockerEncrypted']],
    ['PrinterConnectionId',['USB','Network','Corporate','Universal','File','Custom','Local']],
    ['NetworkCategoryId',['Public','Private','DomainAuthenticated']],
    ['NetworkDomainId',['NonDomain','Domain','DomainAuthenticated']],
    ['VPNConnectionStatusId',['Connected','Disconnected']]
  ]);
  function deviceDescriptor(kind,property,value){
    if(!deviceTypes.get(kind)?.includes(property)||!value||typeof value!=='string'||value.length>1024||/[\x00-\x1f?]/.test(value))return false;
    if(deviceChoices.has(property))return deviceChoices.get(property).some(x=>x.toUpperCase()===value.toUpperCase());
    if(property==='VID'||property==='PID')return /^[A-F0-9]{4}$/i.test(value);
    if(property==='VID_PID')return value!=='_'&&/^[A-F0-9*]*_[A-F0-9*]*$/i.test(value)&&value.split('_').every(part=>
      !part||part.replaceAll('*','').length<=4&&(part.includes('*')||part.length===4));
    return !value.includes('*')||['InstancePathId','HardwareId','DeviceId','SerialNumberId','PathId','NameId',
      'VPNServerAddressId','VPNDnsSuffixId','PrintOutputFileNameId','PrintDocumentNameId'].includes(property);
  }
  function deviceIdentity(s){
    if(typeof s!=='string')return false;
    if(/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i.test(s))return s!=='00000000-0000-0000-0000-000000000000';
    if(!/^S-1-(0|[1-9][0-9]{0,14})(?:-(?:0|[1-9][0-9]{0,9})){1,15}$/i.test(s))return false;
    const parts=s.split('-');
    return Number(parts[2])<=281474976710655&&parts.slice(3).every(x=>Number(x)<=4294967295);
  }
  function currentDevicePolicy(dc){
    return dc&&('AccessModel' in dc||'Conditions' in dc||[...dc.Sources,...dc.Entries].some(row=>
      Object.keys(row).some(k=>/^(EntryKnown|ConditionCount|ConditionMode|ReportedDefault|DefaultConflict|GroupDocument|RuleDocument|GroupCount|RuleCount)$/i.test(k))));
  }
  function validDevicePolicy(dc,report,archive){
    const count=(x,n=100000)=>Number.isInteger(x)&&x>=0&&x<=n;
    const id=s=>typeof s==='string'&&/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(s)&&s!=='00000000-0000-0000-0000-000000000000';
    const ids=xs=>Array.isArray(xs)&&xs.length<=100000&&xs.every(id);
    const equal=(a,b)=>Array.isArray(b)&&a.length===b.length&&a.every((x,i)=>x===b[i]);
    const bool=x=>typeof x==='boolean';
    const label=x=>x===null||typeof x==='string'&&x.length<=2048;
    if(dc.AccessModel!==1||!bool(dc.GroupsCollected)||!bool(dc.RulesCollected)||!count(dc.Unparsed)||!count(dc.MissingGroups)||
        !['Sources','Groups','Descriptors','Rules','Entries','Conditions'].every(k=>Array.isArray(dc[k])&&
          dc[k].length<=100000&&dc[k].every(x=>x&&typeof x==='object'&&!Array.isArray(x)))||
        !dc.Sources.length||dc.Sources.length>2||!dc.Groups.length&&!dc.Rules.length||
        dc.Groups.length&&!dc.GroupsCollected||dc.Rules.length&&!dc.RulesCollected||
        dc.Descriptors.length>10000||dc.Conditions.length>10000)return false;
    const sources=new Map(),groups=new Map(),ruleIds=new Set(),entryIds=new Set(),missing=new Set(),described=new Map();
    const bound=(row,parent)=>typeof row.SourceFile==='string'&&sources.get(row.SourceHash)===row.SourceFile&&(!parent||parent.SourceHash===row.SourceHash);
    let fallback=null,conflict=false;
    for(const s of dc.Sources){
      if(typeof s.SourceHash!=='string'||!/^[0-9A-F]{64}$/.test(s.SourceHash)||sources.has(s.SourceHash)||
          !s.SourceFile||typeof s.SourceFile!=='string'||!count(s.DecodingLayers,2)||!count(s.Documents,2)||!s.Documents||
          !bool(s.DefaultConflict)||!bool(s.GroupDocument)||!bool(s.RuleDocument)||!count(s.GroupCount)||!count(s.RuleCount)||
          s.Documents!==Number(s.GroupDocument)+Number(s.RuleDocument)||!s.GroupDocument&&s.GroupCount||!s.RuleDocument&&s.RuleCount||
          dc.Groups.filter(g=>g.SourceHash===s.SourceHash).length!==s.GroupCount||
          dc.Rules.filter(r=>r.SourceHash===s.SourceHash).length!==s.RuleCount)return false;
      if(s.ReportedDefault!==null){
        if(!['DefaultAllow','DefaultDeny'].includes(s.ReportedDefault)||s.DefaultConflict)return false;
        if(fallback&&fallback!==s.ReportedDefault)conflict=true;
        fallback=s.ReportedDefault;
      }
      if(s.DefaultConflict)conflict=true;
      sources.set(s.SourceHash,s.SourceFile);
      if(archive){
        const files=report.CABIntelligence?.Manifest?.Files;
        if(!Array.isArray(files)||files.filter(x=>x?.File===s.SourceFile&&x.Sha256===s.SourceHash).length!==1)return false;
      }
    }
    if(dc.GroupsCollected!==dc.Sources.some(s=>s.GroupDocument)||dc.RulesCollected!==dc.Sources.some(s=>s.RuleDocument))return false;
    if(!archive&&dc.Sources[0].SourceHash!==report.ReportMetadata.SourceSha256||
        (conflict?null:fallback)!==dc.DefaultEnforcement)return false;
    let unparsed=Number(conflict);
    for(const g of dc.Groups){
      if(!id(g.GroupId)||groups.has(g.GroupId)||!bound(g)||!label(g.Name)||typeof g.Type!=='string'||g.Type.length>2048||
          !label(g.MatchType)||!bool(g.Supported)||!count(g.Properties,10000)||g.Supported&&(!deviceModes.includes(g.MatchType)||!g.Properties))return false;
      if(!g.Supported)unparsed++;
      groups.set(g.GroupId,g);described.set(g.GroupId,0);
    }
    for(const p of dc.Descriptors){
      const g=groups.get(p.GroupId);
      if(!g||g.Name!==p.Group||typeof p.Property!=='string'||!bool(p.Supported)||
          (p.Supported?!deviceDescriptor(g.Type,p.Property,p.Value):g.Supported||p.Value!==null))return false;
      described.set(p.GroupId,described.get(p.GroupId)+1);
    }
    if(dc.Groups.some(g=>described.get(g.GroupId)!==g.Properties))return false;

    let entry=0,condition=0;
    for(const r of dc.Rules){
      if(!id(r.RuleId)||ruleIds.has(r.RuleId)||!bound(r)||!label(r.Name)||!count(r.Entries)||!bool(r.ScopeKnown)||
          ![r.Included,r.Excluded,r.Parameters,r.Unresolved].every(ids)||r.ScopeKnown&&!r.Included.length)return false;
      if(r.ScopeKnown&&[...r.Included,...r.Excluded].some(k=>groups.has(k)&&groups.get(k).Type!=='Device'))return false;
      ruleIds.add(r.RuleId);
      if(!r.ScopeKnown)unparsed++;
      const refs=new Set(),unresolved=new Set([...r.Included,...r.Excluded,...r.Parameters].filter(k=>!groups.has(k)));
      for(const key of unresolved)missing.add(key);
      if(!equal([...unresolved].sort(),r.Unresolved))return false;
      for(let i=1;i<=r.Entries;i++){
        const e=dc.Entries[entry++];
        if(!e||!bound(e,r)||e.RuleId!==r.RuleId||e.Rule!==r.Name||!id(e.EntryId)||entryIds.has(e.EntryId)||e.Order!==i||
            !bool(e.EntryKnown)||!bool(e.Restricted)||!count(e.ConditionCount,10000)||!ids(e.ParameterGroups)||
            ![e.Action,e.Sid,e.ComputerSid,e.Options,e.ConditionMode].every(label)||!count(e.AccessMask,4294967295)||
            e.UnknownBits!==e.AccessMask-(e.AccessMask&127)||
            !equal(deviceRights.filter((x,k)=>e.AccessMask&(1<<k)),e.Operations))return false;
        entryIds.add(e.EntryId);
        if(e.EntryKnown){
          const options=e.Action==='AuditDenied'?['0','1','2','3']:e.Action==='AuditAllowed'?['0','1','2']:
            e.Action==='Allow'?['0','4','8','16']:['0','4'];
          if(!['Allow','Deny','AuditAllowed','AuditDenied'].includes(e.Action)||!e.AccessMask||e.UnknownBits||
              e.Options!==null&&!options.includes(e.Options)||[e.Sid,e.ComputerSid].some(s=>s!==null&&!deviceIdentity(s))||
              e.Restricted!==!!(e.Sid||e.ComputerSid||e.ConditionCount)||
              (e.ConditionCount?!deviceModes.includes(e.ConditionMode):e.ConditionMode!==null))return false;
        }else unparsed++;
        const listed=[];
        for(const ref of e.ParameterGroups)refs.add(ref);
        for(let j=1;j<=e.ConditionCount;j++){
          const c=dc.Conditions[condition++];
          if(!c||!bound(c,e)||c.RuleId!==r.RuleId||c.EntryId!==e.EntryId||c.Order!==j||!bool(c.Supported)||!label(c.Type)||!label(c.MatchType)||!ids(c.GroupIds)||
              e.EntryKnown&&!c.Supported||c.Supported&&(!deviceTypes.has(c.Type)||c.Type==='Device'||
              !deviceModes.includes(c.MatchType)||!c.GroupIds.length))return false;
          for(const k of c.GroupIds){
            if(c.Supported&&groups.has(k)&&groups.get(k).Type!==c.Type)return false;
            listed.push(k);
          }
        }
        if(!equal(listed,e.ParameterGroups))return false;
      }
      if(refs.size!==r.Parameters.length||!equal([...refs].sort(),[...r.Parameters].sort()))return false;
    }
    return dc.Unparsed===unparsed&&dc.MissingGroups===missing.size&&entry===dc.Entries.length&&condition===dc.Conditions.length;
  }

  function deviceCombine(mode,tests){
    if(!tests.length||!deviceModes.includes(mode))return null;
    const all=mode.endsWith('All'),match=tests.includes(!all)?!all:tests.includes(null)?null:all;
    return match===null?null:mode.startsWith('MatchExclude')?!match:match;
  }
  // Match a literal sequence of segments. A * is the only supported
  // wildcard. Policy text and device input never become regular expressions.
  function devicePattern(pattern,value){
    const parts=pattern.split('*');
    if(parts.length===1)return pattern===value;
    const first=parts[0],last=parts[parts.length-1];
    if(!value.startsWith(first)||!value.endsWith(last))return false;
    let pos=first.length;
    for(let i=1;i<parts.length-1;i++){
      if(!parts[i])continue;
      const at=value.indexOf(parts[i],pos);
      if(at<0)return false;
      pos=at+parts[i].length;
    }
    return pos<=value.length-last.length;
  }
  function deviceUsb(values){
    const data={VID:'',PID:'',invalid:false};
    function record(field,code){
      if(!code)return;
      if(!/^[A-F0-9]{4}$/.test(code)||data[field]&&data[field]!==code)data.invalid=true;
      else data[field]=code;
    }
    record('VID',values.VID);record('PID',values.PID);
    function pathIds(text,required){
      const path=/^(?:USB[\\/])?VID[_:]?([A-F0-9]{4})&PID[_:]?([A-F0-9]{4})(?:&(?:REV|MI)_[A-F0-9]{2,4})*(?:[\\/][^\\/*?]+)?$/.exec(text);
      if(path){record('VID',path[1]);record('PID',path[2]);}
      else if(required||/^USB[\\/]VID[_:]/.test(text))data.invalid=true;
    }
    const pair=(values.VID_PID||'').replace(/&AMP;/g,'&');
    if(pair){
      const simple=/^([A-F0-9]{4})[_:\- ]?([A-F0-9]{4})$/.exec(pair);
      const single=/^(VID|PID)[_:]?([A-F0-9]{4})$/.exec(pair);
      if(simple){record('VID',simple[1]);record('PID',simple[2]);}
      else if(single)record(single[1],single[2]);
      else pathIds(pair,true);
    }
    for(const key of ['DeviceId','InstancePathId','HardwareId'])if(values[key])pathIds(values[key],false);
    return data;
  }
  function deviceField(kind,property){return kind==='Device'?property:kind+' · '+property;}
  function deviceEvaluate(dc,properties){
    const values=Object.fromEntries(Object.entries(properties).map(([k,v])=>[k,v.trim().toUpperCase()]));
    const usb=deviceUsb(values),groups=new Map(dc.Groups.map(g=>[g.GroupId,g])),states=new Map(),tests=new Map();
    const props=new Map(dc.Groups.map(g=>[g.GroupId,[]]));
    function match(kind,p){
      if(!p.Supported||!deviceDescriptor(kind,p.Property,p.Value))return null;
      const pattern=p.Value.toUpperCase();
      if(['VID','PID','VID_PID'].includes(p.Property)){
        if(usb.invalid)return null;
        const halves=p.Property==='VID_PID'?pattern.split('_'):p.Property==='VID'?[pattern,'']:['',pattern];
        const tests=halves.map((expected,i)=>{
          const actual=i?usb.PID:usb.VID;
          if(!expected)return true;
          return actual?devicePattern(expected,actual):null;
        });
        return deviceCombine('MatchAll',tests);
      }
      if(usb.invalid&&['InstancePathId','DeviceId','HardwareId'].includes(p.Property))return null;
      const actual=values[deviceField(kind,p.Property)];
      if(!actual||actual.length>1024||/[*?\x00-\x1f]/.test(actual)||!deviceDescriptor(kind,p.Property,actual))return null;
      const path=['InstancePathId','HardwareId','DeviceId','PathId','PrintDocumentNameId','PrintOutputFileNameId'].includes(p.Property);
      const tidy=s=>path?s.replaceAll('/','\\'):s;
      return devicePattern(tidy(pattern),tidy(actual));
    }
    for(const p of dc.Descriptors){
      const group=groups.get(p.GroupId);
      if(!group)continue;
      const value=match(group.Type,p);
      props.get(p.GroupId).push(value);tests.set(p,value);
    }
    for(const group of dc.Groups){
      const facts=props.get(group.GroupId);
      states.set(group.GroupId,group.Supported===true&&facts.length===group.Properties?deviceCombine(group.MatchType,facts):null);
    }
    const groupMatch=(id,kind)=>groups.get(id)?.Type===kind?states.get(id)??null:null;
    function scope(r){
      if(r.ScopeKnown!==true||!Array.isArray(r.Included)||!r.Included.length||!Array.isArray(r.Excluded))return 'Needs evidence';
      const include=r.Included.map(id=>groupMatch(id,'Device')),exclude=r.Excluded.map(id=>groupMatch(id,'Device'));
      if(exclude.includes(true))return 'Excluded';
      if(include.includes(false))return 'Out of scope';
      return include.includes(null)||exclude.includes(null)?'Needs evidence':'In scope';
    }
    const scoped=dc.Rules.map(r=>({...r,scope:scope(r)}));
    const result={usb,states,tests,scoped,trace:[],rights:[],conditions:new Map()};
    if(dc.AccessModel!==1||!dc.RulesCollected)return result;
    const byEntry=new Map(dc.Entries.map(e=>[e.EntryId,[]])),byRule=new Map(dc.Rules.map(r=>[r.RuleId,[]]));
    for(const c of dc.Conditions)byEntry.get(c.EntryId).push(c);
    // Membership evidence is positive only. A different ID cannot rule out
    // membership in an unlisted group or assert complete directory coverage.
    function identities(key){
      const items=(values[key]||'').split(/[\s,;]+/).filter(Boolean).map(s=>s.replace(/^\{(.+)\}$/,'$1'));
      return new Set(items.every(deviceIdentity)?items:[]);
    }
    const users=identities('Known user or group IDs'),machines=identities('Known computer or group IDs');
    function entryConditions(e){
      if(!e.EntryKnown)return {matched:null,detail:'Unsupported entry'};
      const evidence=[],blocks=[];
      if(e.Sid)evidence.push(['User or group',users.has(e.Sid.toUpperCase())?true:null]);
      if(e.ComputerSid)evidence.push(['Computer or group',machines.has(e.ComputerSid.toUpperCase())?true:null]);
      const details=byEntry.get(e.EntryId);
      for(const c of details){
        const test=deviceCombine(c.MatchType,c.GroupIds.map(id=>groupMatch(id,c.Type)));
        result.conditions.set(c,test);
        blocks.push(test);
      }
      if(blocks.length)evidence.push(['Parameters',deviceCombine(e.ConditionMode,blocks)]);
      const matched=evidence.length?deviceCombine('MatchAll',evidence.map(x=>x[1])):true;
      const describe=([label,test])=>label+' · '+(test===true?'matched':test===false?'no match':'needs evidence');
      const detail=evidence.map(describe);
      if(details.length)detail.push(e.ConditionMode);
      for(const c of details){
        const names=c.GroupIds.map(id=>groups.get(id)?.Name||id);
        detail.push(describe([c.Type+' '+c.MatchType+' ('+names.join(', ')+')',result.conditions.get(c)]));
      }
      return {matched,detail:detail.join(' / ')||'None reported'};
    }
    for(const e of dc.Entries)byRule.get(e.RuleId).push({entry:e,...entryConditions(e)});

    const primary=values.PrimaryId,declared=!!primary&&deviceDescriptor('Device','PrimaryId',primary);
    const complete=dc.GroupsCollected&&dc.RulesCollected&&!dc.Unparsed&&!dc.MissingGroups&&scoped.every(r=>r.Entries>0);
    for(let k=0;k<deviceRights.length;k++){
      const operation=deviceRights[k],bit=1<<k,applicable=!declared||((primary==='PRINTERDEVICES')===(bit===64));
      const entries=[],selected=[],pending=[],audits=[];
      // Order is local to one rule. An earlier unknown entry makes a later
      // fallback conditional. A different rule may disagree with both.
      let incomplete=false;
      for(const rule of scoped){
        const possible=['In scope','Needs evidence'].includes(rule.scope);
        let taken=false,uncertain=false;
        if(possible&&(!rule.Entries||!rule.ScopeKnown))incomplete=true;
        for(const candidate of byRule.get(rule.RuleId)){
          const {entry:e,matched,detail}=candidate,action=e.Action;
          if(e.AccessMask&&!(e.AccessMask&bit))continue;
          const row={operation,bit,rule,e,detail,evaluation:'',audit:''};
          const audit=action==='AuditAllowed'||action==='AuditDenied';
          if(!applicable)row.evaluation='Not applicable';
          else if(!possible)row.evaluation=rule.scope;
          else if(matched===false)row.evaluation='Condition failed';
          else if(audit){
            row.evaluation=rule.scope==='In scope'&&matched===true?'Audit candidate':'Conditional audit';
            audits.push(row);
          }else if(taken)row.evaluation='Later entry';
          else if(rule.scope!=='In scope'||matched!==true){
            row.evaluation='Needs evidence';
            pending.push(row);uncertain=true;
          }else{
            taken=true;
            if(uncertain){row.evaluation='Possible fallback';pending.push(row);}
            else {row.evaluation='First match';selected.push(row);}
          }
          entries.push(row);
        }
      }
      const actions=new Set(selected.map(x=>x.e.Action));
      let decision,basis;
      if(!applicable){decision='Not applicable';basis='Device type';}
      else if(!declared){decision='Needs evidence';basis=primary?'Unknown device type':'Supply PrimaryId';}
      else if(actions.size>1){decision='Conflicting rules';basis='Rule order unresolved';}
      else if(pending.length||incomplete){decision='Needs evidence';basis='Scope or conditions';}
      else if(selected.length){decision=selected[0].e.Action;basis='First match in '+selected.length+(selected.length===1?' rule':' rules');}
      else if(!complete){decision='Needs evidence';basis='Incomplete policy';}
      else if(dc.DefaultEnforcement){decision=dc.DefaultEnforcement==='DefaultDeny'?'Default deny':'Default allow';basis='Reported default';}
      else {decision='No default';basis='No matching entry';}
      const auditStates=new Set();
      const outcome=decision==='Default allow'?'Allow':decision==='Default deny'?'Deny':decision;
      for(const row of audits){
        if(outcome!=='Allow'&&outcome!=='Deny')row.audit='Needs evidence';
        else if((row.e.Action==='AuditAllowed')!==(outcome==='Allow'))row.audit='Other outcome';
        else if(selected.length&&selected.every(x=>x.e.Options==='4'))row.audit='Suppressed';
        else if(row.evaluation==='Conditional audit')row.audit='Needs evidence';
        else if(selected.some(x=>x.e.Options==='4'))row.audit='Needs evidence';
        else{
          const code=Number(row.e.Options||0);
          row.audit=code===3?'Notification + event':code===2?'Event':
            code===1&&row.e.Action==='AuditDenied'?'Notification':'No action';
        }
        if(row.audit!=='Other outcome')auditStates.add(row.audit);
      }
      result.rights.push({operation,bit,decision,basis,audit:[...auditStates].join(' · ')||'—',
        first:selected.length,uncertain:pending.length,entries});
      for(const row of entries)result.trace.push(row);
    }
    return result;
  }
