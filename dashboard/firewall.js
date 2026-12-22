  // Syntax only. No DNS, sockets, URL navigation or time-zone assumptions.
  function firewallIp(value){
    if(typeof value!=='string'||!/^[0-9a-fA-F:.]{2,45}(?:%[0-9]{1,10})?$/.test(value))return false;
    let [base,zone]=value.split('%');
    if(zone!=null&&(!base.includes(':')||String(+zone)!==zone||+zone>4294967295))return false;
    if(base.includes('.')){
      const index=base.lastIndexOf(':'),parts=base.slice(index+1).split('.');
      if(parts.length!==4||!parts.every(p=>/^(?:0|[1-9][0-9]{0,2})$/.test(p)&&+p<=255))return false;
      if(index===-1)return true;
      base=base.slice(0,index+1)+'0:0';
    }
    const halves=base.split('::');
    const words=halves.flatMap(h=>h?h.split(':'):[]);
    return (halves.length===1?words.length===8:halves.length===2&&words.length<8)&&
      words.every(p=>/^[0-9a-fA-F]{1,4}$/.test(p));
  }

  function validFirewall(report){
    const log=report.FirewallLog,m=report.ReportMetadata;
    const live=m.FirewallOrigin==='Active profiles';
    const obj=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
    if(!obj(log)||Object.keys(log).some(k=>k.toLowerCase()==='coverage')||!(live||m.FirewallOrigin==='Saved logs')||
       !(m.Kind==='Firewall'||(m.Kind==='Diagnostics'&&live&&obj(report.Endpoint))))return false;
    const uint=(n,max=4294967295)=>Number.isInteger(n)&&n>=0&&n<=max;
    const fits=(n,max)=>n===null||uint(n,max);
    const stamp=t=>typeof t==='string'&&/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$/.test(t)&&operationalClock(t)==='ISO';
    const {Sources:s,Headers:h,Rows:r,Issues:e,Groups:g}=log;
    if(![s,h,r,e,g].every(a=>Array.isArray(a)&&a.length<=100000&&a.every(obj))||
       !s.length||s.length>32||h.length>4096||r.length+e.length>100000||g.length>r.length)return false;
    const seen=new Map(),profiles=new Set(),states=[],events=new Map(),groups=new Map();
    const names=['Domain','Private','Public'];
    let bytes=0;
    for(const [index,f] of s.entries()){
      if(f.SourceId!==index+1||!['Lines','Comments','BlankLines','Records','Rejected','LossMarkers'].every(k=>uint(f[k],250000))||
        f.Lines!==f.Comments+f.BlankLines+f.Records+f.Rejected+f.LossMarkers)return false;
      if(live){
        if(typeof f.Profiles!=='string'||f.Profiles.length>21)return false;
        let last=-1;
        for(const label of f.Profiles.split(',')){
          const id=names.indexOf(label);
          if(id<=last||profiles.has(label))return false;
          profiles.add(label);last=id;
        }
      }else if(f.Profiles!==null)return false;
      if(f.Status==='Unavailable'||f.Status==='Limit reached'){
        if(!live||f.Lines||f.Bytes!==null||f.Sha256!==null||f.File!==null||f.DuplicateOf!==null)return false;
      }else{
        if(!uint(f.Bytes,67108864)||f.Bytes<f.Lines||typeof f.File!=='string'||!f.File.trim()||f.File.length>1024||
          /[\\/\x00-\x1f]/.test(f.File)||f.File==='.'||f.File==='..'||typeof f.Sha256!=='string'||!/^[A-F0-9]{64}$/.test(f.Sha256))return false;
        bytes+=f.Bytes;
        const prior=seen.get(f.Sha256);
        if(prior){
          if(f.Status!=='Duplicate'||f.DuplicateOf!==prior.SourceId||f.Lines||f.Bytes!==prior.Bytes)return false;
        }else{
          if(f.Status==='Duplicate'||f.DuplicateOf!==null)return false;
          seen.set(f.Sha256,f);
        }
      }
      states.push({f,headers:0,records:0,rejected:0,loss:0,clock:'Unspecified',layout:null,fields:0,invalid:false});
    }
    if(bytes>67108864||(live&&profiles.size!==3))return false;
    for(const [type,rows] of [['header',h],['traffic',r],['issue',e]]){
      let last=0;
      for(const row of rows){
        if(!uint(row.SourceId,s.length)||!row.SourceId)return false;
        const state=states[row.SourceId-1];
        if(!uint(row.Line,state.f.Lines)||!row.Line)return false;
        const key=row.SourceId*300000+row.Line;
        if(key<=last||events.has(key))return false;
        events.set(key,{type,row,state});last=key;
      }
    }
    const required='date time action protocol src-ip dst-ip src-port dst-port size tcpflags tcpsyn tcpack tcpwin icmptype icmpcode info'.split(' ');
    const allowed=new Set([...required,'path','pid']);
    const reasons=['No supported fields','Oversized record','Column count','Invalid loss marker','Invalid record'];
    for(const key of [...events.keys()].sort((a,b)=>a-b)){
      const {type,row:x,state:t}=events.get(key);
      if(type==='header'){
        t.headers++;
        if(x.Kind==='Version'||x.Kind==='Invalid version'){
          if(x.Kind==='Invalid version')t.invalid=true;
          if(x.Value!==null)return false;
          t.clock='Unspecified';t.layout=null;t.fields=0;
        }else if(x.Kind==='Clock'){
          if(!['Local','GMT','UTC',null].includes(x.Value))return false;
          t.clock=x.Value??'Unspecified';
          if(!x.Value)t.invalid=true;
        }else if(x.Kind==='Fields'){
          t.fields=x.Line;t.layout=null;
          if(x.Value===null)t.invalid=true;
          else{
            if(typeof x.Value!=='string'||x.Value.length>256)return false;
            const parts=x.Value.split(' '),layout=new Set(parts);
            if(layout.size!==parts.length||!required.every(p=>layout.has(p))||!parts.every(p=>allowed.has(p)))return false;
            t.layout=layout;
          }
        }else return false;
        continue;
      }
      if(x.Clock!==t.clock)return false;
      if(type==='issue'){
        if(x.Kind==='INFO-EVENTS-LOST'){
          if(!t.layout||!stamp(x.Timestamp)||!uint(x.Reported)||x.Reported===0)return false;
          t.loss++;
        }else if(x.Kind==='Incomplete live line'){
          if(!live||x.Line!==t.f.Lines||x.Timestamp!==null||x.Reported!==null)return false;
          t.rejected++;
        }else{
          if(!reasons.includes(x.Kind)||x.Timestamp!==null||x.Reported!==null||
            (x.Kind==='No supported fields')!==!t.layout)return false;
          t.rejected++;
        }
        continue;
      }
      if(!t.layout||x.LayoutLine!==t.fields||!stamp(x.Timestamp)||
        !['ALLOW','DROP','OPEN','CLOSE','OPEN-INBOUND'].includes(x.Action)||
        typeof x.Protocol!=='string'||!(/^[A-Z][A-Z0-9_.-]{0,15}$/.test(x.Protocol)||
          (/^(?:0|[1-9][0-9]{0,2})$/.test(x.Protocol)&&+x.Protocol<=255))||
        !firewallIp(x.SourceIp)||!firewallIp(x.DestinationIp)||!fits(x.SourcePort,65535)||!fits(x.DestinationPort,65535)||
        !fits(x.PacketBytes)||!fits(x.TcpSyn)||!fits(x.TcpAck)||!fits(x.TcpWin)||!fits(x.IcmpType,255)||!fits(x.IcmpCode,255)||
        !fits(x.Pid)||(!t.layout.has('pid')&&x.Pid!==null)||(!t.layout.has('path')&&x.Direction!==null)||
        !['RECEIVE','SEND','FORWARD','UNKNOWN',null].includes(x.Direction)||
        (x.TcpFlags!==null&&(typeof x.TcpFlags!=='string'||!/^[A-Za-z0-9.]{1,16}$/.test(x.TcpFlags)))||
        (x.Info!==null&&(typeof x.Info!=='string'||x.Info==='-'||!/^[\x21-\x7e]{1,128}$/.test(x.Info))))return false;
      t.records++;
      const k=x.Action+'|'+x.Protocol+'|'+(x.Direction??'');
      if(!groups.has(k))groups.set(k,{Action:x.Action,Protocol:x.Protocol,Direction:x.Direction,Records:0});
      groups.get(k).Records++;
    }
    for(const t of states){
      const f=t.f;
      if(t.headers>f.Comments||t.records!==f.Records||t.rejected!==f.Rejected||t.loss!==f.LossMarkers)return false;
      const expected=t.invalid||t.loss||t.rejected?'Gaps':t.records?'Parsed':'Empty';
      if(!['Duplicate','Unavailable','Limit reached',expected].includes(f.Status))return false;
    }
    if(m.Kind==='Diagnostics'){
      const ep=report.Endpoint;
      const keys=['FirewallLog','FirewallLogTruncated','FirewallLogGaps','Detailed'];
      if(Object.keys(ep).some(k=>keys.some(n=>n!==k&&n.toLowerCase()===k.toLowerCase())))return false;
      if(keys.slice(0,3).some(k=>Object.hasOwn(ep,k))){
        const preview=ep.FirewallLog,gaps=s.some(f=>['Unavailable','Gaps','Limit reached'].includes(f.Status));
        if(ep.Detailed!==true||!Array.isArray(preview)||preview.length>500||preview.length>r.length||
          (r.length&&!preview.length)||ep.FirewallLogTruncated!==(r.length>preview.length)||ep.FirewallLogGaps!==gaps)return false;
        const names={Time:'Timestamp',Source:'SourceIp',Destination:'DestinationIp'};
        const fields=['Time','Source','Destination','SourceId','Line','Clock','Protocol','SourcePort','DestinationPort',
          'Action','Direction','Pid','PacketBytes'];
        if(!preview.every((x,i)=>obj(x)&&fields.every(k=>x[k]===r[r.length-preview.length+i][names[k]||k])))return false;
      }else if(Object.hasOwn(ep,'Detailed')&&ep.Detailed!==false)return false;
    }
    return groups.size===g.length&&[...groups.values()].every((a,i)=>Object.keys(a).every(k=>g[i][k]===a[k]));
  }

  function showFirewall(report){
    const data=report.FirewallLog,sources=arr(data.Sources),issues=arr(data.Issues);
    const count=status=>sources.filter(f=>f.Status===status).length;
    const c=report.ReportMetadata.Redacted?data.Coverage:{
      Files:sources.length,Records:data.Rows.length,Unavailable:count('Unavailable')+count('Limit reached'),Duplicates:count('Duplicate'),Gaps:count('Gaps'),
      Rejected:sum(sources,'Rejected'),LossMarkers:sum(sources,'LossMarkers'),
      Reported:issues.reduce((n,x)=>n+(x.Reported??0),0)
    };
    const drops=data.Groups.filter(x=>x.Action==='DROP').reduce((n,x)=>n+x.Records,0);
    main.append(el('div','metrics',
      kpi('Traffic records',fmt(c.Records),fmt(data.Groups.length)+' groups','firewall'),
      kpi('Recorded drops',fmt(drops),'Action marked DROP','shield'),
      kpi('Log sources',fmt(c.Files),fmt(c.Duplicates)+' copies · '+fmt(c.Unavailable)+' unavailable','diagnostics'),
      kpi('Coverage gaps',fmt(c.Gaps),fmt(c.Rejected)+' rejected · '+fmt(c.LossMarkers)+' loss markers','alert',c.Gaps||c.Unavailable?'warn':'')));
    if(c.Gaps||c.Unavailable)main.append(notice('Coverage is incomplete. '+fmt(c.Reported)+' reported lost across '+fmt(c.LossMarkers)+
      ' markers. Loss counters describe gaps in logging. Only traffic marked DROP contributes to recorded drops.'));
    if(!c.Records)main.append(notice('No usable traffic rows. An empty log cannot establish whether traffic occurred.','info'));
    const filters=[['Action',r=>r.Action],['Protocol',r=>r.Protocol],['Direction',r=>r.Direction]];
    const dimensions=[col('Action','Action'),col('Protocol','Protocol'),col('Direction','Direction')];
    const summary=grid('Traffic groups',data.Groups,[...dimensions,numCol('Records','Records')],{filters,
      sub:report.ReportMetadata.Redacted?'Addresses, process IDs, ports, file identities and times withheld. Unrecognized protocol names are grouped as Other.':
        'Each physical traffic line counts once per distinct file. Rotated files can contain overlapping records.'});
    if(report.ReportMetadata.Redacted){main.append(summary);return;}
    const source=numCol('Source','SourceId'),line=numCol('Line','Line');
    const inspect=x=>detail('Traffic record',
      group('Recorded event',descriptions(Object.entries(x))),
      group('Source file',descriptions(Object.entries(sources[x.SourceId-1]))));
    const numeric=(title,key)=>col(title,key,v=>text(v),true,'',key);
    const flow=grid('Traffic records',data.Rows,[
      col('Recorded time','Timestamp',(v,x)=>button(text(v),()=>inspect(x),'link'),false,'','Timestamp'),
      col('Clock','Clock'),...dimensions,
      col('Source IP','SourceIp',null,false,'','SourceIp'),numeric('Source port','SourcePort'),
      col('Destination IP','DestinationIp',null,false,'','DestinationIp'),numeric('Destination port','DestinationPort'),
      numeric('PID','Pid'),numeric('Bytes','PacketBytes'),numeric('Source','SourceId'),line,numeric('Field line','LayoutLine'),
      col('TCP flags','TcpFlags',null,false,'','TcpFlags'),numeric('SYN','TcpSyn'),numeric('ACK','TcpAck'),
      numeric('Window','TcpWin'),numeric('ICMP type','IcmpType'),numeric('ICMP code','IcmpCode'),col('Info','Info')
    ],{filters:[...filters,['Source file',r=>r.SourceId]],inputs:[
      ['Either address',(x,q)=>lower(x.SourceIp).includes(q)||lower(x.DestinationIp).includes(q)],
      ['Either port',(x,q)=>[x.SourcePort,x.DestinationPort].some(p=>p!=null&&String(p)===q)],
      ['Process ID',(x,q)=>x.Pid!=null&&String(x.Pid)===q]],
      sub:'Select a time for the original fields. Address matches literal text. Port and process ID require exact values. Times use the recorded clock.'});
    main.append(flow,summary,
      grid('Log sources',sources,[source,col('File','File'),col('Profiles','Profiles'),col('Status','Status'),
        numCol('Records','Records'),numCol('Rejected','Rejected'),numCol('Loss markers','LossMarkers'),
        numCol('Duplicate of','DuplicateOf'),numCol('Bytes','Bytes'),numCol('Lines','Lines'),numCol('Comments','Comments'),
        numCol('Blank lines','BlankLines'),col('SHA-256','Sha256')],{
        sub:report.ReportMetadata.FirewallOrigin==='Active profiles'?'Profiles sharing a file are listed together. Individual traffic lines do not identify their profile.':
          'Saved files in input order. Exact file copies appear once in the traffic table.'}),
      grid('Coverage issues',issues,[source,line,col('Reason','Kind'),col('Recorded time','Timestamp'),col('Clock','Clock'),
        numCol('Reported lost','Reported')],{filters:[['Reason',x=>x.Kind]],blank:'No rejected traffic lines or loss markers in the files read.'}),
      grid('Field history',data.Headers,[source,line,col('Header','Kind'),col('Value','Value')],{
        sub:'A version line resets the field list and clock. Unsupported field lists block further records until a valid list appears.'}));
  }
