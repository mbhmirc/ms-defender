  // A JSON parser keeps only the last copy of a key. Check original names,
  // including escaped aliases, before treating a dropped file as evidence.
  function uniquePreferenceKeys(source) {
    if(source.length>8388608)return false;
    const stack=[];
    for(const m of source.matchAll(/[{}[\]]|"(?:[^"\\]|\\.)*"|-?[0-9][0-9eE+.\-]*/g)) {
      const t=m[0];
      if(t==='{'||t==='[')stack.push(t==='{'?new Set():null);
      else if(t==='}'||t===']')stack.pop();
      else if(t.startsWith('"')){
        let i=m.index+t.length;
        while(i<source.length&&/\s/.test(source[i]))i++;
        if(source[i]===':'){
          const key=JSON.parse(t).toLowerCase(),keys=stack.at(-1);
          if(!keys||keys.has(key))return false;
          keys.add(key);
        }
      } else if(!/^\d+$/.test(t))return false;
      if(stack.length>48)return false;
    }
    return true;
  }
  function preferenceHistory(report) {
    const insist=ok=>{if(!ok)throw Error('Preference field');};
    const keys=(o,list)=>insist(o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===list.length&&list.every(k=>Object.hasOwn(o,k)));
    const hex=v=>typeof v==='string'&&/^[0-9A-F]{64}$/.test(v);
    const matches=(v,re)=>typeof v==='string'&&re.test(v);
    const int=(v,max)=>Number.isSafeInteger(v)&&v>=0&&v<=max;
    const labels=['EnableFileHashComputation','PromptEvidenceCollection'];
    const flags=['Antivirus','Service','RealTime','OnAccess','Behavior','Ioav','Tamper'];
    const versions=['Platform','Engine','Signature'];
    const sourceKeys=['ComputerName','StartedMs','FinishedMs','MarkerId','MarkerTicks','HashPolicy','HashProduct','SourceSha256','Fields','Mode',...versions,...flags];
    const byName=(a,b)=>a.toUpperCase()<b.toUpperCase()?-1:a.toUpperCase()>b.toUpperCase()?1:0;
    const yes='C642C4B92649A1E433D9EB65C67A81BAB8B20AF0728BDA7D5F50A9E78D51A2D7';
    const no='4C60A28A713FAF9C586BDCDD033E8E698332A488B61CDBA19D4C47EFB045C086';
    const nil='73EBD84063735ABEBA9725911F9D45B364234FC6C0E8808EA37663FD9FEB5721';
    const omitted='03A5AFEABC5C885C32E5CC057DFAA6C0B7C8F528F501C31B6AA334C3AA774FC3';
    const empty='AD9C2E7DBF555494C0899C627992A2D7A0B3251961463A06C9CD5C7C39D0AB1D';
    const samples=[],fields=[],changes=[],maps=[],sources=new Set();
    const meta=report.ReportMetadata,h=report.PreferenceHistory;
    function validateField(f,typed) {
      keys(f,['Name','Type','Shape','Count','Value','Digest','ContentDigest']);
      const {Name:n,Type:t,Shape:s,Count:c,Value:v,Digest:d,ContentDigest:a}=f;
      insist(matches(n,/^[A-Za-z][A-Za-z0-9_]{0,127}$/)&&labels.every(k=>n.toUpperCase()!==k.toUpperCase()||n===k));
      insist(typed?matches(t,/^(?:[SU]Int(?:8|16|32|64)|Boolean|String|DateTime|Real32|Real64|Char16|Instance|Reference|Unknown)(?:Array)?$/):t==='Legacy');
      insist(s==='Boolean'?typeof v==='boolean'&&(!typed||t==='Boolean')&&d===(v?yes:no):v===null);
      if(s==='Array') {
        insist(![yes,no,nil,omitted].some(hash=>d===hash||a===hash));
        insist(typed&&t.endsWith('Array')&&int(c,65536)&&hex(d)&&hex(a)&&(c===0)===(d===empty)&&(c===0)===(a===empty)&&(c>1||d===a));
        return;
      }
      insist(c===null&&a===null);
      if(s==='Unsupported'){insist(typed&&d===null);return;}
      insist(hex(d));
      if(s==='Null'){insist(d===(h.Format==='WindowsPowerShellGuard'?omitted:nil));return;}
      if(s==='Boolean')return;
      insist(![yes,no,nil,omitted].includes(d));
      insist(typed?d!==empty&&(s==='Text'&&t==='String'||s==='Integer'&&/^[SU]Int(?:8|16|32|64)$/.test(t)||
        ['DateTime','Interval'].includes(s)&&t==='DateTime'):s==='Digest');
    }
    function hashStatus(observed,policy,product) {
      const known=x=>x==='Enabled'||x==='Disabled';
      if(known(policy)&&known(product)&&policy!==product)return 'Registry conflict';
      if(!known(policy)&&!known(product))return known(observed)?'Preference only':'Unavailable';
      if(!known(observed))return 'Registry only';
      return observed===(known(policy)?policy:product)?'Matches preference':'Differs from preference';
    }
    function change(a,b) {
      if(!a)return 'Added';
      if(!b)return 'Removed';
      if(a.Shape==='Unsupported'||b.Shape==='Unsupported')return 'Unobserved';
      if(a.Type!==b.Type)return 'Type changed';
      if(a.Digest===b.Digest) {
        insist(a.Shape===b.Shape&&a.Count===b.Count&&a.ContentDigest===b.ContentDigest);
        return 'Unchanged';
      }
      if(a.ContentDigest!==null&&a.ContentDigest===b.ContentDigest) {
        insist(a.Count===b.Count&&a.Count>1);
        return 'Order changed';
      }
      return 'Changed';
    }
    function compare(i,prior,index) {
      const union=Array.from(new Set([...prior.keys(),...index.keys()])).sort(byName);
      for(const key of union) {
        const a=prior.get(key),b=index.get(key),row={From:i,To:i+1,Name:(a||b).Name,Change:change(a,b)};
        for(const [side,f] of [['Before',a],['After',b]])for(const prop of ['Type','Shape','Count','Value','Digest'])row[side+prop]=f?.[prop]??null;
        changes.push(row);
      }
    }
    try {
      insist(meta.Kind==='Preferences'&&!meta.Redacted&&matches(meta.ComputerName,/^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/));
      insist(Array.isArray(report.PerformanceImpactTable)&&!report.PerformanceImpactTable.length);
      keys(h,['Version','Format','Identity','Samples']);
      const typed=h.Format==='Snapshot';
      insist(h.Version===1&&(typed||['WindowsPowerShellGuard','PowerShell7Guard'].includes(h.Format))&&h.Identity===(typed?'Recorded':'Supplied'));
      insist(Array.isArray(h.Samples)&&h.Samples.length>=(typed?1:2)&&h.Samples.length<=32);
      const id=(v,max)=>v===null||matches(v,/^[1-9]\d{0,18}$/)&&BigInt(v)<=max;
      const utc=v=>new Date(v).toISOString().replace('T',' ').slice(0,-1);
      const registry=['Enabled','Disabled','Absent','Unsupported','Unavailable'];
      let start=-1,end=-1;
      for(const [i,s] of h.Samples.entries()) {
        keys(s,sourceKeys);
        insist(s.ComputerName===meta.ComputerName&&int(s.StartedMs,253402300799999)&&int(s.FinishedMs,253402300799999));
        insist(s.StartedMs>start&&s.StartedMs>=end&&s.FinishedMs>=s.StartedMs&&(typed?s.FinishedMs-s.StartedMs<=3600000:s.FinishedMs===s.StartedMs));
        start=s.StartedMs;end=s.FinishedMs;
        insist(id(s.MarkerId,9223372036854775807n)&&id(s.MarkerTicks,3155378975999999999n)&&
          (typed?(s.MarkerId===null)===(s.MarkerTicks===null):s.MarkerId!==null&&s.MarkerTicks===null));
        insist(h.Samples.length===1?s.SourceSha256===null:hex(s.SourceSha256)&&!sources.has(s.SourceSha256));
        sources.add(s.SourceSha256);
        insist(Array.isArray(s.Fields)&&s.Fields.length>0&&s.Fields.length<=512);
        const index=new Map();
        for(const f of s.Fields) {
          validateField(f,typed);
          const key=f.Name.toUpperCase();
          insist(!index.has(key));
          index.set(key,f);
        }
        const row={Sample:i+1,ComputerName:s.ComputerName,ObservedUtc:utc(start),FinishedUtc:typed?utc(end):null,Format:h.Format,Identity:h.Identity,Settings:index.size};
        for(const k of versions)insist(s[k]===null||typed&&matches(s[k],/^[0-9]{1,10}(?:\.[0-9]{1,10}){1,5}$/));
        insist(s.Mode===null||matches(s.Mode,/^[A-Za-z][A-Za-z0-9 .()_-]{0,63}$/));
        for(const k of flags)insist(s[k]===null||typeof s[k]==='boolean');
        for(const k of ['HashPolicy','HashProduct'])insist(typed?registry.includes(s[k]):s[k]==='Not recorded');
        for(const k of [...versions,'Mode',...flags,'HashPolicy','HashProduct','MarkerId','MarkerTicks','SourceSha256'])row[k]=s[k];
        const observed=label=>{
          const f=index.get(label.toUpperCase());
          return !f?'Not listed':f.Value===null?'Unavailable':f.Value?'Enabled':'Disabled';
        };
        row.HashObserved=observed(labels[0]);
        row.HashComparison=hashStatus(row.HashObserved,s.HashPolicy,s.HashProduct);
        row.PromptEvidence=observed(labels[1]);
        samples.push(row);
        for(const key of [...index.keys()].sort(byName))fields.push({Sample:i+1,...index.get(key)});
        if(i)compare(i,maps[i-1],index);
        maps.push(index);
      }
      return {samples,fields,changes,maps};
    } catch {return null;}
  }
  function showPreferences(report) {
    const data=preferenceHistory(report);
    if(!data){ main.append(notice('Invalid preference history. Check the source files.'));return; }
    const {samples,fields,changes,maps}=data,latest=samples.at(-1),multiple=samples.length>1;
    const unobserved=changes.filter(x=>x.Change==='Unobserved').length;
    const skipped=fields.filter(x=>x.Shape==='Unsupported').length;
    const changed=changes.filter(x=>['Changed','Type changed','Order changed'].includes(x.Change)).length;
    const add=changes.filter(x=>x.Change==='Added').length,remove=changes.filter(x=>x.Change==='Removed').length;
    main.append(el('div','metrics',
      kpi('Observations',fmt(samples.length),fmt(latest.Settings)+' preferences in the last read','clock'),
      kpi('Changed values',multiple?fmt(changed):'—','Includes type and order changes','compare'),
      kpi('New / missing',multiple?fmt(add)+' / '+fmt(remove):'—','Names in adjacent observations','preferences'),
      kpi('Unobserved',multiple?fmt(unobserved):fmt(skipped),multiple?'Comparisons with unsupported values':'Unsupported values','alert',skipped?'warn':'')));
    main.append(notice('Private evidence. Preference digests can reveal values by guessing. Keep the report and every export local.','info'));
    if(latest.Identity==='Supplied')main.append(notice('Supplied device and PowerShell family. These older snapshots did not record the host, platform, end time or serializer. Only compare guards from the same source and version.'));
    if(samples.some(s=>s.HashComparison==='Registry conflict'||s.HashComparison==='Differs from preference'))
      main.append(notice('File hash readings disagree. These sources were read separately. A value under the policy key alone does not establish who configured it.'));
    const field=(k,label=k)=>col(label,k,null,false,'',k);
    const bool=v=>v==null?'—':v?'Enabled':'Disabled';
    const boolField=(k,label=k)=>col(label,k,bool,false,'',k);
    const pick=(k,label,open)=>col(label,k,(v,x)=>button(text(v),()=>open(x),'link'),false,'',k);
    const detailField=x=>descriptions(Object.entries(x).map(([k,v])=>[k,k==='Value'?bool(v):v]));
    const inspect=x=>detail(x.Name,detailField(x));
    const compare=x=>{
      const sides=[x.From,x.To].map(n=>{
        const f=maps[n-1].get(x.Name.toUpperCase());
        return panel(head('Observation '+n,samples[n-1].ObservedUtc+' UTC'),body(f?detailField(f):hint('Name absent from this observation.')));
      });
      detail(x.Name,hint(x.Change),el('div','pair',...sides));
    };
    if(multiple){
      const initial=changes.some(x=>x.Change!=='Unchanged')?'Differences and gaps':'';
      const options=['Differences and gaps',...new Set(changes.map(r=>r.Change))];
      main.append(grid('Preference comparison',changes,[
        numCol('From','From'),numCol('To','To'),pick('Name','Preference',compare),
        col('Change','Change',v=>tag(v,v==='Unobserved'?'medium':'info')),
        boolField('BeforeValue','Before'),boolField('AfterValue','After'),
        field('BeforeShape','Prior shape'),field('AfterShape','New shape'),field('BeforeType','Prior type'),field('AfterType','New type'),
        field('BeforeCount','Prior items'),field('AfterCount','New items'),field('BeforeDigest','Prior SHA-256'),field('AfterDigest','New SHA-256')],{
        filters:[['Change type',r=>r.Change,initial,options,(x,v)=>v==='Differences and gaps'?x.Change!=='Unchanged':x.Change===v],['Ending observation',r=>r.To]],
        sub:'Select a preference to inspect both observations. Added and removed refer to visible names. A matching digest covers only the value returned at the two reads. This comparison cannot identify who made a change.'}));
    } else main.append(notice('Compare this JSON with a second observation using Compare-MsDefenderPreference to see changes.','info'));
    main.append(grid('Observations',samples,[
      numCol('Sample','Sample'),pick('ObservedUtc','Started (UTC)',x=>detail('Observation '+x.Sample,descriptions(Object.entries(x)))),
      numCol('Settings','Settings'),field('Platform'),field('Engine'),field('Signature'),field('Mode'),boolField('RealTime','Real-time protection'),
      field('HashObserved','File hashing'),field('HashPolicy','Policy key'),field('HashProduct','Product key'),field('HashComparison','File hash comparison'),
      field('PromptEvidence','Prompt evidence'),boolField('Antivirus'),boolField('Service'),boolField('OnAccess','On access'),boolField('Behavior'),
      boolField('Ioav','IOAV'),boolField('Tamper'),field('FinishedUtc','Finished (UTC)'),field('Format'),field('Identity'),field('ComputerName','Host'),
      field('MarkerId','Record ID'),field('MarkerTicks','Record UTC ticks'),field('SourceSha256','Source SHA-256')],{
      sub:'File hashing and prompt evidence show preference readings. Registry columns show the file hashing DWORDs. These flags cannot prove enforcement, licensing or actual data collection.'}),
      grid('Preference fields',fields,[
        numCol('Sample','Sample'),pick('Name','Preference',inspect),field('Type'),field('Shape'),boolField('Value','Boolean'),field('Count','Items'),
        field('Digest','Ordered SHA-256'),field('ContentDigest','Sorted SHA-256')],{
        filters:[['Observation',r=>r.Sample],['Shape',r=>r.Shape],['Data type',r=>r.Type]],
        sub:'The sorted digest counts repeated items and ignores order. Null means the provider returned no value. A digest alone does not reveal the original type in older guards.'}));
  }
