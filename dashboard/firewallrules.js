  // The field list comes from trusted application code at build time.
  const policyTables=/*@@FIREWALL_RULE_FIELDS@@*/[];
  function firewallRules(report){
    const meta=report.ReportMetadata,ep=report.Endpoint,p=report.FirewallPolicy;
    const stores=['ActiveStore','PersistentStore'];
    const obj=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
    const shape=(v,n)=>obj(v)&&Object.keys(v).length===n;
    if(!shape(p,1)||!Array.isArray(p.Tables)||p.Tables.length!==14||policyTables.length!==7||
        meta.Kind!=='Diagnostics'||meta.FirewallRules!=='Local stores'||!obj(ep)||
        Object.keys(ep).some(k=>['firewallrules','firewallrulestruncated'].includes(k.toLowerCase()))) return null;
    const sources=[],rows=[],comparisons=[],sets=[];
    let remaining=16777216;
    const validField=v=>v===null||(typeof v==='string'&&v.trim()&&v.length<=4096&&!/[\x00-\x1f]/.test(v)&&(remaining-=v.length)>=0);
    const key=r=>r.InstanceId?.replace(/[a-z]/g,c=>c.toUpperCase())??null;
    const lookup=(t,k)=>t.State!=='Captured'?t.State:k===null?'No identity':
      !t.index.has(k)?'Missing':t.index.get(k)<0?'Ambiguous':'Matched';
    const controls=['Enabled','Direction','Action','Profile','EdgeTraversalPolicy'];
    for(const [s,store] of stores.entries()){
      const tables=[],joined=[];
      for(const [i,d] of policyTables.entries()){
        const t=p.Tables[s*7+i];
        if(!shape(t,7)||t.Store!==store||t.Kind!==d.Kind||
            !['Captured','Unavailable','Unsupported','Limit reached'].includes(t.State)||
            typeof t.ReadUtc!=='string'||!/^\d{4}-\d\d-\d\d \d\d:\d\d:\d\d$/.test(t.ReadUtc)||operationalClock(t.ReadUtc)!=='ISO'||
            !Number.isInteger(t.ElapsedMs)||t.ElapsedMs<0||t.ElapsedMs>2147483647||
            !Array.isArray(t.Rows)||t.Count!==t.Rows.length||t.Count>10000||(t.State!=='Captured'&&t.Count))return null;
        const index=new Map(),summary={Store:store,Kind:t.Kind,State:t.State,ReadUtc:t.ReadUtc,ElapsedMs:t.ElapsedMs,
          Count:t.Count,MissingId:0,Ambiguous:0,Linked:0,Unmatched:0,Unresolved:0};
        for(const [pos,item]of t.Rows.entries()){
          if(!shape(item,d.Fields.length)||!d.Fields.every(f=>Object.hasOwn(item,f)&&validField(item[f])))return null;
          const k=key(item);
          if(k===null)summary.MissingId++;
          else index.set(k,index.has(k)?-1:pos+1);
        }
        tables.push({...t,index,summary,definition:d});sources.push(summary);
      }
      const rules=tables[0];
      for(const t of tables){
        for(const item of t.Rows){
          const k=key(item);
          if(k===null)continue;
          if(t.index.get(k)<0){t.summary.Ambiguous++;continue;}
          const result=lookup(rules,k);
          t.summary[result==='Matched'?'Linked':result==='Missing'?'Unmatched':'Unresolved']++;
        }
      }
      for(const [i,rule]of rules.Rows.entries()){
        const k=key(rule),state=lookup(rules,k);
        const row={...rule,Store:store,Ordinal:i+1,RuleStatus:state};
        let complete=state==='Matched'&&controls.every(f=>rule[f]!=null);
        for(const t of tables.slice(1)){
          const d=t.definition,match=state==='Matched'?lookup(t,k):state;
          row[d.Label+'Status']=match;
          const peer=match==='Matched'?t.Rows[t.index.get(k)-1]:null;
          if(!peer)complete=false;
          for(const field of d.Fields)if(field!=='InstanceId')row[field]=peer?.[field]??null;
        }
        row.Coverage=complete?'Complete':'Partial';
        rows.push(row);joined.push(row);
      }
      sets.push({rules,joined});
    }
    const seen=new Set(),[active,local]=sets;
    for(const row of rows){
      const k=key(row);
      if(k!==null&&seen.has(k))continue;
      if(k!==null)seen.add(k);
      const ax=lookup(active.rules,k),bx=lookup(local.rules,k);
      const a=active.rules.index.get(k),b=local.rules.index.get(k);
      const relation=k===null?'No identity':ax==='Ambiguous'||bx==='Ambiguous'?'Ambiguous':
        ax==='Matched'&&bx==='Matched'?'Paired':
        ax==='Matched'&&bx==='Missing'&&!local.rules.summary.MissingId?'Active only':
        bx==='Matched'&&ax==='Missing'&&!active.rules.summary.MissingId?'Persistent only':'Unresolved';
      const pair={InstanceId:row.InstanceId,Relation:relation,
        ActiveOrdinal:a>0?a:k===null&&row.Store===stores[0]?row.Ordinal:null,
        PersistentOrdinal:b>0?b:k===null&&row.Store===stores[1]?row.Ordinal:null,
        Coverage:'Partial',Controls:null,Conditions:null,Program:null,Labels:null,Runtime:null,Unobserved:null};
      if(relation==='Paired'){
        const x=active.joined[a-1],y=local.joined[b-1];
        const unknown=[];
        const diff=fields=>fields.filter(f=>{
          if(x[f]===y[f])return false;
          if(x[f]===null||y[f]===null){unknown.push(f);return false;}
          return true;
        }).join(', ')||null;
        if(x.Coverage==='Complete'&&y.Coverage==='Complete')pair.Coverage='Complete';
        const conditions=[];
        for(const d of policyTables.slice(1)){
          if(x[d.Label+'Status']!=='Matched'||y[d.Label+'Status']!=='Matched')continue;
          for(const f of d.Fields){
            if(f==='Program')pair.Program=diff([f]);
            else if(f!=='InstanceId')conditions.push(f);
          }
        }
        pair.Controls=diff(controls);pair.Conditions=diff(conditions);
        pair.Labels=diff(['Name','DisplayName','DisplayGroup']);
        pair.Runtime=diff(['PrimaryStatus','EnforcementStatus','StatusCode']);
        if(unknown.length){pair.Unobserved=unknown.join(', ');pair.Coverage='Partial';}
      }
      comparisons.push(pair);
    }
    return {sources,rows,comparisons,sets};
  }

  function showFirewallRules(report){
    const model=firewallRules(report);
    if(!model){main.append(notice('Invalid firewall policy. Recreate this private report.','bad'));return;}
    const {sources,rows,comparisons,sets}=model;
    const unavailable=sources.filter(t=>t.State!=='Captured').length;
    const incomplete=rows.filter(x=>x.Coverage!=='Complete').length;
    const unlinked=sources.reduce((n,t)=>n+t.MissingId+t.Unmatched+t.Ambiguous+t.Unresolved,0);
    const paired=comparisons.filter(x=>x.Relation==='Paired');
    const changed=paired.filter(p=>p.Controls||p.Conditions).length;
    const total=set=>set.rules.State==='Captured'?fmt(set.joined.length):'Unavailable';
    main.append(el('div','metrics',
      kpi('Active store',total(sets[0]),'Includes disabled rules','firewall'),
      kpi('Persistent store',total(sets[1]),'Local persistent policy','registry'),
      kpi('Paired rules',fmt(paired.length),fmt(changed)+' with differing controls or conditions','compare'),
      kpi('Partial rows',fmt(incomplete),fmt(unavailable)+' tables unavailable','alert',incomplete||unavailable?'warn':'')));
    if(incomplete||unavailable||unlinked)main.append(notice('Incomplete evidence. '+fmt(unlinked)+
      ' source records have missing, unmatched or ambiguous links. A blank condition may be unknown. Only explicit Any values are shown as Any.'));
    const inspect=x=>detail(text(x.DisplayName||x.InstanceId),descriptions(Object.entries(x)));
    const compare=x=>{
      const sides=[x.ActiveOrdinal,x.PersistentOrdinal].map((n,i)=>{
        const row=n?sets[i].joined[n-1]:null;
        return panel(head(i?'Persistent store':'Active store'),body(row?descriptions(Object.entries(row)):hint('No unique corresponding rule.')));
      });
      detail('Rule comparison',descriptions(Object.entries(x)),el('div','pair',...sides));
    };
    const field=(k,label=k)=>col(label,k,null,false,'',k);
    const pick=(k,label,open)=>col(label,k,(v,x)=>button(text(v),()=>open(x),'link'),false,'',k);
    const profile=(r,value)=>{
      const [wanted,any]=value.split(' + ');
      return (any&&r.Profile==='Any')||!!r.Profile?.split(/\s*,\s*/).includes(wanted);
    };
    const options=['Any','Domain','Private','Public','Domain + Any','Private + Any','Public + Any'];
    const asFields=line=>line.split(' ').map(k=>field(k,k.replace(/([a-z])([A-Z])/g,'$1 $2').toLowerCase().replace(/^./,x=>x.toUpperCase())));
    const listing=grid('Rule inventory',rows,[
      field('Store'),pick('DisplayName','Display name',inspect),field('Enabled'),field('Direction'),field('Action'),field('Profile'),
      field('Protocol'),field('LocalPort','Local port'),field('RemotePort','Remote port'),field('Program'),field('Coverage'),
      ...asFields('InstanceId Name DisplayGroup PrimaryStatus EnforcementStatus EdgeTraversalPolicy PolicyStoreSource PolicyStoreSourceType StatusCode IcmpType DynamicTarget Package LocalAddress RemoteAddress Service InterfaceAlias InterfaceType RuleStatus PortStatus ApplicationStatus AddressStatus ServiceStatus InterfaceStatus InterfaceTypeStatus'),
      numCol('Ordinal','Ordinal')],{
        filters:[['Store',r=>r.Store],['Direction',r=>r.Direction],['Action',r=>r.Action],['Enabled',r=>r.Enabled],
          ['Listed profile',r=>r.Profile,'',options,profile],['Coverage',r=>r.Coverage]],
        inputs:[['Name or program',(r,q)=>[r.DisplayName,r.Program].some(v=>typeof v==='string'&&v.toLowerCase().includes(q))]],
        sub:'Select a name for all rule and filter details. Listed profiles match explicit labels. Choose a + Any option to include every-profile rules.'});
    main.append(listing,grid('Store comparison',comparisons,[
      pick('InstanceId','Instance ID',compare),field('Relation'),field('Coverage'),field('Controls'),field('Conditions'),
      field('Program','Program text'),field('Labels'),field('Runtime','Runtime status'),field('Unobserved','Missing on one side'),
      col('Active row','ActiveOrdinal',null,true,'','ActiveOrdinal'),col('Persistent row','PersistentOrdinal',null,true,'','PersistentOrdinal')],{
        filters:[['Relation',r=>r.Relation],['Comparison coverage',r=>r.Coverage]],
        sub:'Select an ID to compare recorded fields side by side. Reads occur separately. Labels, program paths and status text may differ between stores. These differences alone cannot establish a policy change or predict a packet decision.'}),
      grid('Policy reads',sources,[
        field('Store'),field('Kind','Table'),field('State'),field('ReadUtc','Started (UTC)'),
        ...'ElapsedMs Count Linked MissingId Ambiguous Unmatched Unresolved'.split(' ').map(k=>numCol(k,k))],{
        filters:[['Read state',r=>r.State]],
        sub:'Each filter joins only to a unique rule in the same store. Unlinked filters are counted separately.'}));
  }
