  // Match aliases in one report only. Never open a source path or contact a tenant.
  const sensorFields=/*@@SENSOR_FIELDS@@*/{};

  function sensorMember(name,member) {
    const leaf=lower(name.split('/').at(-1));
    return sensorFields.Members.find(x=>x.Parser===member.Parser&&x.Files.some(f=>lower(f)===leaf));
  }
  function missingSensorIdentity(bundle){
    return arr(bundle?.Files).some(row=>typeof row==='object'&&!Array.isArray(row)&&(
      Object.keys(row).some(k=>['sensorsourceid','componentlimited'].includes(lower(k)))||
      bundle.ComponentSchema==='AnalyzerComponents/2'&&sensorMember(row.File,row)));
  }

  function compareSensorReadings(rows) {
    const rules=sensorFields.Readings;
    const checks=[],sides=new Map();
    const key=x=>x.Field+'/'+x.Side;
    for(const rule of rules)sides.set(key(rule),{count:0,missing:0,groups:new Set()});
    for(const x of rows) {
      if(x.State==='Duplicate')continue;
      const side=sides.get(key(x));
      side.count++;
      if(x.State==='Conflict')side.conflict=true;
      else if(x.State==='Missing')side.missing++;
      else if(x.Group===null)side.incomplete=true;
      else side.groups.add(x.Group);
    }
    function result(a,b) {
      if([a,b].some(s=>s.conflict||s.groups.size>1))return 'Conflict';
      if([a,b].some(s=>s.incomplete||s.groups.size&&s.missing))return 'Incomplete';
      if(!a.groups.size||!b.groups.size)return 'Missing';
      return a.groups.has([...b.groups][0])?'Match':'Mismatch';
    }
    let summary=null;
    for(let i=0;i<rules.length;i++)for(let j=i+1;j<rules.length;j++){
      const left=rules[i],right=rules[j];
      if(left.Field!==right.Field)continue;
      const a=sides.get(key(left)),b=sides.get(key(right));
      const primary=left.Field==='Organisation'&&left.Side==='Current'&&right.Side==='Onboarding policy';
      if(!a.count&&!b.count||!primary&&(!a.count||!b.count))continue;
      const outcome=result(a,b);
      if(primary&&['Match','Mismatch'].includes(outcome))summary=outcome==='Match';
      checks.push({Field:left.Field,Left:left.Side,Right:right.Side,Outcome:outcome,LeftSources:a.count,RightSources:b.count});
    }
    return {checks,summary};
  }

  function validSensorIdentity(report) {
    const bundle=report.SupportBundle,data=bundle.SensorIdentity,inventory=analyzerInventory(report,true);
    const shape=(obj,n)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===n;
    const count=x=>Number.isSafeInteger(x)&&x>=0;
    if(!shape(data,4)||data.Format!=='SensorIdentity/1'||!inventory||
        !Array.isArray(data.Sources)||!data.Sources.length||data.Sources.length>4096||
        !Array.isArray(data.Readings)||data.Readings.length>12288||!Array.isArray(data.Checks)||data.Checks.length>15||
        !Array.isArray(bundle.Findings)||!Array.isArray(bundle.Components)||bundle.Components.length&&
        !['AnalyzerComponents/1','AnalyzerComponents/2'].includes(bundle.ComponentSchema))return false;
    const rules=sensorFields.Readings,seen=new Map(),components=new Map();
    for(const row of bundle.Components)if(row.Withheld){
      const key=[row.SourceFile,row.Section,row.Field].join('/');
      if(!components.has(key))components.set(key,[]);
      components.get(key).push(row.Observation);
    }
    let n=0,j=0,mapping,org=false,tenant=false;
    const copies=[],same=new Map();
    for(const [name,member] of inventory.members){
      const kind=sensorMember(name,member);
      if(!kind){
        if(Object.keys(member).some(k=>['sensorsourceid','componentlimited'].includes(lower(k))))return false;
        continue;
      }
      const src=data.Sources[n++];
      if(!shape(src,5)||src.Id!==n||src.Id!==member.SensorSourceId||src.File!==name||src.Role!==kind.Role||
         typeof src.Status!=='string'||name.length>1024||/[\r\n\0]/.test(name)||
         src.Status!==inventory.verify(name,src.Sha256,member.Parser))return false;
      if(src.Role==='Tenant mapping'){
        if(src.Sha256)copies.push(src);
        if(src.Status==='CAB parser')mapping=src;
      }else if(!['Empty','Unreadable or malformed','Analysed',src.Role==='Analyzer'?'Truncated':'Unknown schema'].includes(src.Status))return false;
      let readable=['Analysed','CAB parser','Unknown schema'].includes(src.Status);
      const limited=Object.hasOwn(member,'ComponentLimited');
      if(src.Status==='Truncated'&&src.Role==='Analyzer'){
        if(!limited){
          const oldEvents=!Object.hasOwn(bundle,'ComponentSchema')&&!bundle.Components.length&&bundle.Findings.length===5000;
          if(bundle.ComponentSchema!=='AnalyzerComponents/1'&&!oldEvents)return false;
        }else{
          if(typeof member.ComponentLimited!=='boolean'||(member.ComponentLimited?bundle.Components:bundle.Findings).length!==5000)return false;
          readable=!member.ComponentLimited;
        }
      }else if(limited)return false;
      for(const rule of rules){
        if(rule.Role!==kind.Role)continue;
        const row=data.Readings[j++];
        if(!shape(row,7)||row.SourceId!==n||row.Field!==rule.Field||row.Side!==rule.Side||!count(row.Occurrences))return false;
        if(readable){
          const digest=[src.Sha256.toUpperCase(),member.Parser,rule.Section,rule.Key].join('/');
          const first=same.get(digest);
          if(first&&(first.State!==row.State||first.Group!==row.Group||first.Occurrences!==row.Occurrences))return false;
          same.set(digest,row);
          if(rule.Section){
            const positions=components.get([name,rule.Section,rule.Key].join('/'))||[];
            if(row.Occurrences!==positions.length||row.Observation!==(positions[0]??null))return false;
          }else if(row.Occurrences>1||row.Observation!==null)return false;
          if(row.Occurrences===0?row.State!=='Missing':!['Invalid','Reported'].includes(row.State)&&
             !(row.State==='Conflict'&&row.Occurrences>1))return false;
          if(member.Parser==='Onboarding'&&rule.Field==='Organisation'&&(row.State==='Reported')!==(src.Status==='Analysed'))return false;
        }else{
          const state=src.Status==='Additional snapshot'?'Duplicate':src.Status==='Conflicting snapshots'?'Conflict':'Unavailable';
          if(row.State!==state||row.Occurrences!==0||row.Observation!==null)return false;
        }
        if(row.State==='Reported'){
          const last=seen.get(rule.Field)||0;
          if(!count(row.Group)||row.Group===0||row.Group>last+1)return false;
          seen.set(rule.Field,Math.max(row.Group,last));
        }else if(row.Group!==null)return false;
        if(src===mapping) {
          if(rule.Field==='Organisation')org=row.Group!==null;
          if(rule.Field==='Directory')tenant=row.Group!==null;
        }
      }
    }
    if(n!==data.Sources.length||j!==data.Readings.length)return false;
    const conflicting=new Set(copies.map(x=>x.Sha256)).size>1;
    if(copies.some((src,i)=>conflicting?src.Status!=='Conflicting snapshots':
       i?src.Status!=='Additional snapshot':!['CAB parser','Unreadable or malformed'].includes(src.Status)))return false;
    const meta=report.CABIntelligence.MDEOnboarding;
    if(!mapping?meta!=null:!shape(meta,5)||meta.MappingPresent!==true||meta.SourceFile!==mapping.File||
       meta.HasOrganisation!==org||meta.HasTenant!==tenant||meta.Onboarded!==null)return false;
    const {checks,summary}=compareSensorReadings(data.Readings);
    return bundle.OnboardingOrgMatches===summary&&data.Checks.length===checks.length&&
      checks.every((row,i)=>shape(data.Checks[i],6)&&Object.keys(row).every(k=>row[k]===data.Checks[i][k]));
  }

  function showSensorIdentity(s) {
    const data=s.SensorIdentity;
    if(!data||data.Sources.every(x=>x.Role==='Analyzer')&&data.Readings.every(x=>x.State==='Missing'))return;
    const inventory=new Map(arr(s.Files).map(x=>[x.File,x]));
    const readings=data.Readings.map(x=>({...x,...data.Sources[x.SourceId-1]}));
    const label=row=>row.Group===null?row.State:'Group '+row.Group;
    const source=x=>descriptions([['Recorded field',x.Field],['Reading',label(x)],['Occurrences',x.Occurrences],
      ['First component',x.Observation],['Source number',x.SourceId],['File status',x.Status],
      ['Member',x.File],['Member time (UTC)',inventory.get(x.File)?.ModifiedUtc],['SHA-256',x.Sha256]]);
    function openCheck(x) {
      const match=readings.filter(r=>r.Field===x.Field&&(r.Side===x.Left||r.Side===x.Right));
      const descriptionsByOutcome={
        Match:'Both sides report the same value.',
        Mismatch:'The two sources report different values. Compare their dates and intended scope.',
        Conflict:'One side contains conflicting observations. Check each copy before drawing a conclusion.',
        Missing:'At least one side has no recorded value for this field.',
        Incomplete:'A source was unavailable, malformed, incomplete or lacked a value found in another copy.'
      };
      detail(text(x.Field)+' · '+text(x.Outcome),hint(descriptionsByOutcome[x.Outcome]),
        ...[x.Left,x.Right].map(side=>{
          const records=match.filter(r=>r.Side===side);
          return group(side,...records.slice(0,20).map(source),
            !records.length&&hint('No corresponding source in the inventory.'),
            records.length>20&&hint('Showing the first 20 sources. Filter the recorded readings for the complete list.'));
        }));
    }
    const tone=x=>x==='Reported'?'info':x==='Missing'||x==='Duplicate'?'':'warn';
    if(data.Checks.length) main.append(grid('Sensor identity comparisons',data.Checks,[
      col('Field','Field'),col('First source','Left'),col('Second source','Right'),openCol('Result','Outcome',openCheck),
      numCol('First files','LeftSources'),numCol('Second files','RightSources')],
      {filters:[['Identity field',r=>r.Field],['Comparison result',r=>r.Outcome]],
       sub:'Open a result to inspect both sources. These checks compare saved values only. A matching policy or a mapping file cannot establish the current onboarding state.'}));
    main.append(grid('Sensor identity readings',readings,[
      openCol('Source','Side',x=>detail(text(x.Side)+' · '+text(x.Field),source(x))),
      col('Field','Field'),col('Reading','State',v=>tag(text(v),tone(v))),
      numCol('Group','Group'),numCol('Occurrences','Occurrences'),numCol('Component','Observation'),
      col('Member','File'),col('File status','Status')],
      {filters:[['Identity source',r=>r.Side],['Identity reading',r=>r.State]],
       sub:'Group numbers apply only to the same field in this report. IDs and region names are omitted. SCP means service connection point. Identical tenant mapping copies count once.'}));
  }
