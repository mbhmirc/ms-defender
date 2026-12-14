  // The same scope and identity fields are used in defender-compare.ps1.
  const configurationRules=/*@@CONFIGURATION_RULES@@*/[];
  const recordRules=/*@@RECORD_RULES@@*/[];
  const recordFields=new Set(recordRules.map(rule=>rule.Path));
  function recordOverlap(a,b) {
    const rows=[];
    for(const rule of recordRules) {
      const pick=r=>rule.Path.split('.').reduce((value,k)=>value?.[k],r.CABIntelligence);
      const left=pick(a),right=pick(b),x=Array.isArray(left),y=Array.isArray(right);
      if(!x&&!y) continue;
      const item={Title:rule.Title,Path:rule.Path,Status:!x?'Current only':!y?'Baseline only':'Both',
        Baseline:x?left.length:null,Current:y?right.length:null};
      if(x&&y) {
        const counts=new Map();
        const key=row=>JSON.stringify(rule.Fields.map(k=>k==='@'?row:row[k]));
        for(const row of left) if(row!=null) {
          const id=key(row);
          counts.set(id,(counts.get(id)||0)+1);
        }
        item.Shared=0;
        for(const row of right) if(row!=null) {
          const id=key(row);
          if(counts.get(id)>0) {item.Shared++;counts.set(id,counts.get(id)-1);}
        }
        item.BaselineOnly=left.length-item.Shared;
        item.CurrentOnly=right.length-item.Shared;
      }
      rows.push(item);
    }
    return rows;
  }
  function showRecordOverlap(a,b) {
    const saved=baseline===0&&current===1?payload.Comparison?.EvidenceSets:null;
    const rows=saved||recordOverlap(a,b);
    if(!rows.length) return;
    main.append(grid('Recorded evidence overlap',rows,[
      col('Sample','Title'),col('Reports','Status'),numCol('Baseline','Baseline'),numCol('Current','Current'),
      numCol('Shared','Shared'),numCol('Baseline only','BaselineOnly'),numCol('Current only','CurrentOnly')
    ],{sub:'Matches use selected fields and preserve repeated rows. The sample may end at a collection limit. A different sample cannot establish when a change happened.'}));
  }
  const configurations=new WeakMap();
  function deviceConfiguration(policy,spec) {
    if(spec.RequiresModel&&policy?.AccessModel!==1)return;
    const owner=['Groups','Descriptors'].includes(spec.Part)?'Groups':'Rules';
    const reported=policy?.[owner+'Collected'],members=policy?.[spec.Part];
    if(!Array.isArray(members)||!Array.isArray(policy[owner])||reported===false||reported==null&&!policy[owner].length) return;
    if(spec.Part==='Descriptors') return members;
    const rows=[];
    for(const member of members) for(const key of spec.Fields) {
      let value=member?.[key];
      if(spec.Lists?.includes(key)) {
        if(!Array.isArray(value)||value.some(x=>typeof x!=='string')) value=null;
        else value=value.length?[...new Set(value)].sort().join(', '):'No references';
      } else if(value==null||value==='') continue;
      const row={Setting:key,Value:value};
      for(const identity of spec.Keys) row[identity]=member?.[identity];
      rows.push(row);
    }
    return rows;
  }
  function configurationIndex(report) {
    if(configurations.has(report)) return configurations.get(report);
    const sections=new Map();
    const at=path=>path?.split('.').reduce((value,k)=>value?.[k],report);
    const source=s=>typeof s==='string'&&s.trim()&&!/^unknown$/i.test(s.trim())?s.trim():null;
    for(const spec of configurationRules) {
      const area=spec.Area,sourceData=at(spec.Path)??at(spec.Fallback);
      const raw=spec.Part?deviceConfiguration(sourceData,spec):sourceData;
      if(raw==null||typeof raw!=='object'||Array.isArray(raw)!==!!spec.Name||
        (spec.Detailed&&report.Endpoint?.Detailed===false)) continue;
      const state=at(spec.StatePath);
      if(spec.StatePath&&state!=='Aligned'&&(state!=null||area==='Rule exceptions'&&!raw.length)) continue;
      const values=new Map();
      sections.set(area,values);
      const rows=spec.Name?raw:Object.entries(raw).map(([Setting,Value])=>({Setting,Value}));
      for(const row of rows) {
        if(row==null||area==='Exclusion origins'&&row.Assessment==='Historical only') continue;
        const label=spec.Name==='@'?row:row[spec.Name||'Setting'];
        if(typeof label!=='string'||!label.trim()||spec.Include&&!spec.Include.includes(label)) continue;
        const parts=(spec.Keys||[]).map(k=>String(row[k]??''));
        const id=JSON.stringify([label.trim(),...parts].map(x=>x.toLowerCase()));
        if(!values.has(id)) values.set(id,{Setting:label.trim(),Key:parts.filter(Boolean).join(' / '),
          values:new Set(),sources:new Set(),omitted:false});
        const entry=values.get(id);
        const value=spec.Field?row[spec.Field]:spec.Name?'Reported':row.Value;
        if(value==null||typeof value==='object'||typeof value==='number'&&!Number.isFinite(value)||
          typeof value==='string'&&(/^(?:Unknown|Unavailable|Value omitted|\d+ items|\d+ readable, \d+ unsupported)?$/i.test(value)||
            area==='CAB settings'&&!/^(true|false|-?[0-9]{1,14}|0x[0-9a-f]{1,16})$/i.test(value))) entry.omitted=true;
        else entry.values.add(JSON.stringify(value));
        if(area==='CAB settings'&&source(row.Source)) entry.sources.add(source(row.Source));
        if(area==='Exclusion origins') {
          const labels=[['List','ListConfiguredBy'],['Entry','EntryConfiguredBy'],['Registry','RegistryStores']]
            .filter(([,key])=>source(row[key])).map(([tag,key])=>tag+' - '+source(row[key]));
          if(labels.length) entry.sources.add(labels.join(' | '));
        }
      }
    }
    configurations.set(report,sections);
    return sections;
  }
  function reviewConfiguration(a,b) {
    const Coverage=[],Changes=[];
    if(a.ReportMetadata.Redacted||b.ReportMetadata.Redacted) return {Coverage,Changes};
    const left=configurationIndex(a),right=configurationIndex(b);
    const format=set=>set?.size?[...set].sort().join(' / '):null;
    const different=(x,y)=>x.size!==y.size||[...x].some(v=>!y.has(v));
    for(const {Area,Multiple} of configurationRules) {
      const before=left.get(Area),after=right.get(Area);
      if(!before&&!after) continue;
      const start=Changes.length;
      const item={Area,Status:!before?'Current only':!after?'Baseline only':'Both',
        Baseline:before?.size,Current:after?.size,Shared:0,Unresolved:0,Differences:0};
      Coverage.push(item);
      if(!before||!after) continue;
      for(const id of new Set([...before.keys(),...after.keys()])) {
        const x=before.get(id),y=after.get(id),{Setting,Key}=x||y;
        let State;
        if(!x) State='Current only';
        else if(!y) State='Baseline only';
        else {
          item.Shared++;
          const conflict=!Multiple&&(x.values.size>1||y.values.size>1),unknown=x.omitted||y.omitted;
          if(conflict||unknown) item.Unresolved++;
          const change=different(x.values,y.values)||x.omitted!==y.omitted;
          const source=different(x.sources,y.sources);
          if(!change&&!source) continue;
          State=conflict?'Conflicting observations':change&&unknown?'Value coverage changed':
            change&&source&&x.sources.size&&y.sources.size?'Value and source changed':change?'Value changed':
            !x.sources.size||!y.sources.size?'Source coverage changed':'Source label changed';
        }
        Changes.push({Area,Setting,Key,State,Baseline:format(x?.values),Current:format(y?.values),
          BaselineSource:format(x?.sources),CurrentSource:format(y?.sources)});
      }
      item.Differences=Changes.length-start;
    }
    Changes.sort((x,y)=>collator.compare(x.Area,y.Area)||collator.compare(x.Setting,y.Setting)||collator.compare(x.Key,y.Key));
    return {Coverage,Changes};
  }
  function showConfiguration(a,b) {
    const stored=baseline===0&&current===1?payload.Comparison?.ConfigurationReview:null;
    const review=stored||reviewConfiguration(a,b);
    if(!review.Coverage.length) return;
    const isSame=a.ReportMetadata.ComputerName&&b.ReportMetadata.ComputerName&&
      lower(a.ReportMetadata.ComputerName)===lower(b.ReportMetadata.ComputerName);
    const explanation=(isSame?'':'Host identity differs or is missing. ')+
      'Only shared sections are compared. Unresolved includes hidden values, collection counts and conflicting observations.';
    main.append(grid('Configuration coverage',review.Coverage,[
      col('Area','Area'),col('Reports','Status'),numCol('Baseline','Baseline'),numCol('Current','Current'),
      numCol('Shared','Shared'),numCol('Unresolved','Unresolved'),numCol('Differences','Differences')
    ],{sub:explanation,size:10}));
    const inspect=x=>detail(x.Setting,group(x.Area,descriptions([['Change',x.State],['Identity',x.Key]])),
      group('Baseline',descriptions([['Observed value',x.Baseline],['Reported source',x.BaselineSource]])),
      group('Current',descriptions([['Observed value',x.Current],['Reported source',x.CurrentSource]])),
      hint('A list label applies to the whole list. Registry evidence alone cannot establish the effective policy owner.'));
    main.append(grid('Reported configuration changes',review.Changes,[
      openCol('Setting','Setting',inspect,'path'),col('Area','Area'),col('Change','State'),col('Baseline','Baseline'),col('Current','Current'),
      col('Baseline source','BaselineSource'),col('Current source','CurrentSource'),col('Identity','Key')
    ],{filters:[['Configuration areas',x=>x.Area],['Change types',x=>x.State]],
      sub:'Quotes mark text values. Missing evidence does not establish that a setting was disabled or removed.',
      blank:'No differences found in comparable observations. Check coverage for unresolved or unavailable evidence.'}));
  }
