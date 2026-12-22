  // A JSON parser keeps only the last copy of a key. Check original names,
  // including escaped aliases, before treating a dropped file as evidence.
  function uniquePreferenceKeys(source,review=false,large=false,numberToken=null) {
    if(source.length>(review||large?67108864:8388608))return false;
    const stack=[],parents=[];
    let field='';
    for(const m of source.matchAll(/[{}[\]]|"(?:[^"\\]|\\.)*"|-?[0-9][0-9eE+.\-]*/g)) {
      const t=m[0];
      if(t==='{'||t==='['){
        if(numberToken)parents.push(field);
        stack.push(t==='{'?new Set():null);
      }else if(t==='}'||t===']'){
        stack.pop();
        if(numberToken)parents.pop();
      }
      else if(t.startsWith('"')){
        let i=m.index+t.length;
        while(i<source.length&&/\s/.test(source[i]))i++;
        if(source[i]===':'){
          const key=JSON.parse(t).toLowerCase(),keys=stack.at(-1);
          if(!keys||keys.has(key))return false;
          keys.add(key);field=key;
        }
      } else if(numberToken&&!numberToken(field,t,parents))return false;
      else if(!review&&!/^\d+$/.test(t))return false;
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
      keys(h,['Version','Format','Identity','Samples',...(Object.hasOwn(h,'LocalEvents')?['LocalEvents']:[])]);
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
      return {samples,fields,changes,maps,...preferenceTimeline(h,maps,insist,keys,int,matches)};
    } catch {return null;}
  }
  function preferenceTimeline(h,maps,insist,keys,int,matches) {
    const windows=[],events=[];
    if(!Object.hasOwn(h,'LocalEvents'))return {windows,events};
    const typed=h.Format==='Snapshot',samples=h.Samples,local=h.LocalEvents;
    insist(samples.length>1&&Array.isArray(local)&&local.length===2*(samples.length-1));
    const epoch=621355968000000000n,lastTick=3155378975999999999n;
    const validId=(s,max=9223372036854775807n)=>matches(s,/^[1-9]\d{0,18}$/)&&BigInt(s)<=max;
    const ticksAt=x=>epoch+10000n*BigInt(x);
    const utc=ms=>new Date(ms).toISOString().replace('T',' ').slice(0,-1);
    const atTick=x=>utc(Number(x/10000n-epoch/10000n))+String(x%10000n).padStart(4,'0');
    const defender={2000:'Intelligence updated',2001:'Intelligence update failed',2002:'Engine updated',2003:'Engine update failed',
      2006:'Platform update failed',2014:'Platform updated',5000:'Real-time protection enabled',5001:'Real-time protection disabled',
      5004:'Protection configuration',5007:'Configuration changed',5008:'Engine failure',5009:'Spyware scanning enabled',
      5010:'Spyware scanning disabled',5011:'Virus scanning enabled',5012:'Virus scanning disabled',5013:'Change blocked'};
    const update={19:'Installation succeeded',20:'Installation failed',43:'Installation started'};
    const areas={EnableFileHashComputation:'File hashing',PromptEvidenceCollection:'Prompt evidence',DisableArchiveScanning:'Scan',
      DisableRealtimeMonitoring:'Real-time protection',DisableBehaviorMonitoring:'Real-time protection',DisableIOAVProtection:'Real-time protection',
      DisableOnAccessProtection:'Real-time protection',DisableScriptScanning:'Real-time protection'};
    const seen=['Exclusions','Real-time protection','ASR','Features','Diagnostics','Reporting','Service','Installation','Scan','Intelligence','Platform','Other'];
    const eventKeys=['RecordId','Ticks','Id','Update','Version','PriorVersion','Platform','BeforeArea','AfterArea',
      'BeforeSource','AfterSource','BeforeName','AfterName','BeforeCode','AfterCode'];
    function side(e,k) {
      const area=e[k+'Area'],source=e[k+'Source'],name=e[k+'Name'],code=e[k+'Code'];
      if(area===null)return source===null&&name===null&&code===null;
      if(e.Id!==5007)return false;
      if(source===null)return area==='Other'&&name===null&&code===null;
      if(!['Product','Policy','Default'].includes(source))return false;
      if(name===null)return code===null&&seen.includes(area);
      if(area==='ASR rule')return matches(name,/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/)&&
        name!=='00000000-0000-0000-0000-000000000000'&&[null,0,1,2,6].includes(code);
      return typeof name==='string'&&Object.hasOwn(areas,name)&&areas[name]===area&&[null,0,1].includes(code);
    }
    function relation(e,i) {
      if(e.Id!==5007)return null;
      if(!e.BeforeName||e.BeforeName!==e.AfterName||e.BeforeCode==null||e.AfterCode==null)return 'No comparable pair';
      const key=e.BeforeName.toUpperCase(),a=maps[i].get(key),b=maps[i+1].get(key);
      if(e.BeforeArea==='ASR rule'||a?.Value==null||b?.Value==null)return 'No scalar observations';
      return Number(a.Value)===e.BeforeCode&&Number(b.Value)===e.AfterCode?'Matches observations':'Differs from observations';
    }
    let count=0,total=0;
    for(const [n,w] of local.entries()) {
      const system=n%2===1,i=Math.floor(n/2),x=samples[i],y=samples[i+1];
      const channel=system?'Windows Update':'Defender',labels=system?update:defender;
      keys(w,['From','To','Channel','State','Examined','Events']);
      insist(w.Channel===channel&&w.From===i+1&&w.To===i+2);
      const a=BigInt(x.MarkerId||'0'),b=BigInt(y.MarkerId||'0');
      const lo=ticksAt(x.StartedMs),hi=ticksAt(y.StartedMs);
      const expected=y.StartedMs-x.StartedMs>2678400000?'Interval too long':system?null:!a||!b?'Missing bookmark':
        b<a||a===b&&x.MarkerTicks!==y.MarkerTicks?'Discontinuous':b-a>=32768n?'Limit reached':null;
      insist(expected?w.State===expected:!['Interval too long','Missing bookmark'].includes(w.State));
      insist(Array.isArray(w.Events)&&w.Events.length<=512&&(count+=w.Events.length)<=4096);
      if(w.State===(system?'Read':typed?'Bookmarks matched':'IDs only')) {
        insist(int(w.Examined,32768)&&(total+=w.Examined)<=65536&&w.Examined>=w.Events.length);
        if(!system)insist(BigInt(w.Examined)===b-a+1n&&w.Examined>w.Events.length);
      } else insist(['Discontinuous','Limit reached','Interval too long','Missing bookmark','Unavailable'].includes(w.State)&&w.Examined===null&&!w.Events.length);
      windows.push({From:w.From,To:w.To,Channel:channel,State:w.State,Examined:w.Examined,Included:w.Events.length,
        StartUtc:utc(x.StartedMs),NextUtc:utc(y.StartedMs),StartRecord:system?null:x.MarkerId,EndRecord:system?null:y.MarkerId});
      let prior=system?0n:a;
      for(const e of w.Events) {
        keys(e,eventKeys);
        insist(validId(e.RecordId)&&validId(e.Ticks,lastTick)&&int(e.Id,65535)&&Object.hasOwn(labels,e.Id)&&side(e,'Before')&&side(e,'After'));
        for(const k of ['Version','PriorVersion','Platform'])insist(e[k]===null||matches(e[k],/^(?:[0-9]{1,9}\.){3}[0-9]{1,9}$/));
        const cursor=BigInt(e.RecordId),time=BigInt(e.Ticks),inside=time>=lo&&time<hi;
        insist(cursor>prior);prior=cursor;
        if(system) {
          insist(inside&&['KB2267602','KB4052623','KB5007651'].includes(e.Update)&&e.PriorVersion===null&&e.Platform===null);
          const family={KB2267602:'1.',KB4052623:'4.18.',KB5007651:'10.0.'};
          if(e.Version!==null)insist(e.Version.startsWith(family[e.Update])&&e.Version.split('.').some(p=>Number(p)>255));
        }
        else insist(cursor<=b&&(!typed||cursor!==b||e.Ticks===y.MarkerTicks)&&e.Update===null&&
          ([2000,2002].includes(e.Id)||e.Version===null&&e.PriorVersion===null));
        const row={From:w.From,To:w.To,WhenUtc:atTick(time),Channel:channel,Coverage:w.State,Event:labels[e.Id],
          Clock:inside?'Between starts':'Outside starts',Relation:relation(e,i)};
        for(const k of eventKeys)if(k!=='Ticks')row[k]=e[k];
        events.push(row);
      }
    }
    events.sort((a,b)=>a.WhenUtc!==b.WhenUtc?a.WhenUtc<b.WhenUtc?-1:1:a.From-b.From||
      (a.Channel!==b.Channel?a.Channel<b.Channel?-1:1:Number(BigInt(a.RecordId)-BigInt(b.RecordId))));
    return {windows,events};
  }
  function showPreferenceEvents(data,field,pick) {
    const {events,windows}=data;
    if(!windows.length)return;
    const missing=windows.filter(w=>!['Bookmarks matched','IDs only','Read'].includes(w.State)).length;
    if(missing)main.append(notice('Incomplete event ranges. '+fmt(missing)+' channel reads have no usable results. Check Event coverage for the reason.'));
    const inspect=x=>detail(x.Event,descriptions(Object.entries(x)),
      hint('Sources name registry branches. A matching value or a nearby update cannot establish the actor or cause.'));
    main.append(grid('Preference events',events,[
      field('WhenUtc','Time (UTC)'),field('Channel'),numCol('Id','Id'),pick('Event','Event',inspect),
      field('Update'),field('Version'),field('PriorVersion','Prior version'),field('Platform'),field('Relation','Observation match'),
      field('BeforeArea','Prior area'),field('AfterArea','Next area'),field('BeforeName','Prior field'),field('AfterName','Next field'),
      field('BeforeCode','Prior code'),field('AfterCode','Next code'),field('BeforeSource','Prior source'),field('AfterSource','Next source'),
      field('Coverage'),field('Clock'),field('RecordId','Record ID'),numCol('From','From'),numCol('To','To')],{
        filters:[['Event ID',r=>r.Id],['Channel',r=>r.Channel],['Ending sample',r=>r.To]],
        sub:'Select an event to inspect the recorded fields. Configuration codes refer to the named setting, including settings that disable a feature. A match compares both values with the two observations. It does not establish cause.',
        blank:'No selected records are available. Check the coverage below.'}),
      grid('Event coverage',windows,[
        numCol('From','From'),numCol('To','To'),field('Channel'),field('State'),field('Examined'),numCol('Included','Included'),
        field('StartUtc','First start (UTC)'),field('NextUtc','Next start (UTC)'),field('StartRecord','First ID'),field('EndRecord','Last ID')],{
        sub:'Defender reads check the full sequence including both bookmarks and show selected events after the first. Windows Update reads use the time between starts and show only KB2267602, KB4052623 and KB5007651. A blank count means that range could not be verified.'}));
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
    showPreferenceEvents(data,field,pick);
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
