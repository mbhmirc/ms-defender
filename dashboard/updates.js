  function validLogSources(sources,perSource,total,names) {
    if(!Array.isArray(sources)||!sources.length||sources.length>4096) return false;
    const seen=new Map();
    return sources.every((s,i)=>{
      if(s.Id!==i+1||typeof s.File!=='string'||s.File.length>1024||/[\0\r\n]/.test(s.File)||!names.test(s.File)||
          s.Copy!==(/\.bak$/i.test(s.File)?'Backup':'Current')||typeof s.Sha256!=='string'||!/^[A-F0-9]{64}$/.test(s.Sha256)||
          typeof s.Verified!=='boolean'||!['Attempts','Lines','LongLines','Malformed','Ignored','WarningLines','FirstWarning','ContextOmitted']
            .every(k=>Number.isSafeInteger(s[k])&&s[k]>=0&&s[k]<=s.Lines)||s.Lines>perSource||(total-=s.Lines)<0||
          s.LongLines+s.Malformed>s.Lines||!!s.WarningLines!==!!s.FirstWarning) return false;
      if(!s.Verified) return s.Status==='Failed'&&!s.Lines&&s.DuplicateOf===null;
      if(seen.has(s.Sha256)) return s.Status==='Duplicate'&&s.DuplicateOf===seen.get(s.Sha256)&&!s.Lines;
      seen.set(s.Sha256,s.Id);
      return s.DuplicateOf===null&&['Parsed','Failed','Sampled'].includes(s.Status)&&(s.Status==='Sampled')===!!s.Limit;
    });
  }
  function validSourceMembers(rows,report) {
    if(new Set(rows.map(r=>lower(r.File))).size!==rows.length) return false;
    for(const dict of [report.CABIntelligence?.Manifest,report.SupportBundle]) {
      if(dict==null) continue;
      if(!Array.isArray(dict.Files)||dict.Files.length>4096) return false;
      const map=new Map();
      for(const row of dict.Files) {
        if(typeof row?.File!=='string'||map.has(row.File)) return false;
        map.set(row.File,row.Sha256);
      }
      if(!rows.every(row=>map.get(row.File)===row.Sha256)) return false;
    }
    const meta=report.ReportMetadata;
    return lower(meta.BundleType)!=='log'||rows.length===1&&rows[0].Sha256===meta.SourceSha256;
  }
  function validSignatureHistory(h,report) {
    const {Sources:s,Attempts:a,Components:v,Files:f,Context:ctx}=h;
    if(typeof h.IncludesContext!=='boolean'||!validLogSources(s,100000,250000,/^(?:[^\\/]+\/)*MpSigStub\.log(?:\.bak)?$/i)||
        !validSourceMembers(s,report)||a.length>4000||v.length>36000||f.length>50000||ctx.length>(h.IncludesContext?20000:0)) return false;
    const integer=x=>Number.isSafeInteger(x)&&x>=0;
    const optional=(x,rx)=>x===null||typeof x==='string'&&x.length<=256&&!/[\r\n\0]/.test(x)&&rx.test(x);
    const ver=/^[0-9]{1,9}(?:\.[0-9]{1,9}){3}$/,hash=/^[0-9a-f]{64}$/i;
    const guid=/^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/i;
    const product=/^Microsoft (?:Windows )?Defender(?: Antivirus)?(?: \((?:RS[0-9]|W[0-9]{1,2}|Win[0-9]{1,2})\+?\))?$/i;
    const pkg=/^(?:AM|NIS) (?:BDD|BDE|Delta|Full|Base|Engine)$/i;
    const date=value=>{
      if(value===null) return null;
      if(!optional(value,/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}Z$/)||value.startsWith('0000')) return NaN;
      const t=value.replace(' ','T'),ms=Date.parse(t);
      return Number.isFinite(ms)&&new Date(ms).toISOString().replace('.000Z','Z')===t?ms:NaN;
    };
    const differ=(...fields)=>new Set(fields.filter(x=>x!=null).map(lower)).size>1;
    const used=s.map(()=>0),last=s.map(()=>0),seen=new Set(),names=new Set();
    const pairs=a.map(()=>0),down=a.map(()=>0),bad=a.map(()=>0),engines=a.map(()=>null);
    const inside=(x,line)=>integer(line)&&line>x.StartLine&&line<(x.EndLine??x.LastLine+1);
    const anchor=(x,line)=>{
      const key=x.Id*100001+line;
      if(!inside(x,line)||seen.has(key)) return false;
      seen.add(key);return true;
    };
    for(let i=0;i<a.length;i++){
      const x=a[i],n=x.SourceId-1;
      if(x.Id!==i+1||!integer(x.SourceId)||!s[n]||!['StartLine','LastLine','PhaseCount','Validated','Downgrades','Mismatches','Warnings'].every(k=>integer(x[k]))||
          !['WindowsUpdateStub','LocationChanged','SignaturesUpdated','ClockIssue','Partial','Conflict'].every(k=>typeof x[k]==='boolean')||
          !['DeltaFailure','BddFailure'].every(k=>x[k]===null||integer(x[k]))||
          x.StartLine<=last[n]||x.LastLine<x.StartLine||x.LastLine>s[n].Lines||
          (x.EndLine!==null&&(x.EndLine!==x.LastLine||x.EndLine<=x.StartLine))||
          (x.SuccessLine!==null&&(!inside(x,x.SuccessLine)||!x.PhaseCount||x.SuccessLine===x.FailureLine))||
          (x.FailureLine!==null&&(!inside(x,x.FailureLine)||!x.Warnings))||
          Math.max(x.Warnings,x.PhaseCount)>x.LastLine-x.StartLine) return false;
      if(x.SuccessLine!==null&&(x.SuccessLine<=x.StartLine+1||!anchor(x,x.SuccessLine))) return false;
      if(x.FailureLine!==null&&!anchor(x,x.FailureLine)) return false;
      last[n]=x.LastLine;used[n]++;
      const t=date(x.StartUtc),e=date(x.EndUtc),clock=t===null||x.EndLine!==null&&(e===null||e<t);
      if(Number.isNaN(t)||Number.isNaN(e)||(x.EndLine===null&&e!==null)||x.ClockIssue!==clock||
          x.Seconds!==(!clock&&e!==null?(e-t)/1000:null)||(!x.Partial&&(clock||x.EndLine===null))) return false;
      if(![x.Product,x.UpdateProduct,x.ResultProduct].every(o=>optional(o,product))||
          ![x.ProductId,x.PackageId,x.UpdateId].every(o=>optional(o,guid))||![x.Package,x.ResultPackage].every(o=>optional(o,pkg))||
          ![x.StubVersion,x.EngineVersion,x.PayloadVersion,x.CommandStub].every(o=>optional(o,ver))||
          !optional(x.ErrorCode,/^0x[8-9a-f][0-9a-f]{7}$/i)||!optional(x.Administrator,/^(Yes|No)$/i)||
          !optional(x.ProductStatus,/^(Active|Inactive|Passive|Disabled|Enabled|Not installed|Unknown)$/i)||
          !!x.ResultPackage!==!!x.SuccessLine||!!x.ResultProduct!==!!x.SuccessLine) return false;
      if(!x.Conflict&&(differ(x.Product,x.UpdateProduct,x.ResultProduct)||differ(x.Package,x.ResultPackage)||differ(x.PackageId,x.UpdateId)||
          x.SuccessLine&&(x.FailureLine||x.DeltaFailure||x.BddFailure||x.Mismatches))) return false;
      if(x.Outcome!==(x.Conflict?'Conflict':x.Partial?'Incomplete':x.FailureLine?'Failed':x.SuccessLine?'Updated':'Unconfirmed')) return false;
    }
    if(!s.every((x,i)=>x.Attempts===used[i]&&(h.IncludesContext||!x.ContextOmitted))) return false;
    const cmp=(v,w)=>{
      const y=w.split('.');let i=0;
      for(const x of v.split('.')){const d=Number(x)-Number(y[i++]);if(d) return d;}
      return 0;
    };
    for(const c of v){
      const i=c.AttemptId-1,x=a[i],key=i+'|'+lower(c.Component);
      if(!integer(c.AttemptId)||!x||!c.Component||!optional(c.Component,/^(Engine|(?:AS|AV) (?:base|delta) VDM|NIS (?:engine|base VDM|full VDM)|Platform)$/i)||names.has(key)) return false;
      names.add(key);
      const lines=[c.InventoryLine,c.TargetLine,c.ValidationLine];
      if(!lines.some(Boolean)||lines.some(k=>k!==null&&!anchor(x,k))||!!c.Installed!==!!c.Sha256||(c.Installed&&!c.InventoryLine)||
          !optional(c.Sha256,hash)||![c.Installed,c.Original,c.Updated].every(t=>optional(t,ver))||
          !!c.Target!==!!c.TargetLine||(!optional(c.Target,ver)&&!optional(c.Target,/^Not included$/i))||
          !!c.Original!==!!c.ValidationLine||!!c.Updated!==!!c.ValidationLine) return false;
      if(lower(c.Component)==='engine') engines[i]=c.Installed;
      if(c.ValidationLine){
        const d=cmp(c.Updated,c.Original);
        const mismatch=!!(c.Installed&&cmp(c.Installed,c.Original)||c.Target&&(lower(c.Target)==='not included'?d:cmp(c.Target,c.Updated)));
        if(c.Change!==(d<0?'Downgrade':d>0?'Upgrade':'Same')||c.Mismatch!==mismatch) return false;
        pairs[i]++;if(d<0) down[i]++;if(mismatch) bad[i]++;
      } else if(c.Change!==null||c.Mismatch!==false) return false;
    }
    if(!a.every((x,i)=>x.EngineVersion===engines[i]&&x.Validated===pairs[i]&&x.Downgrades===down[i]&&x.Mismatches===bad[i])) return false;
    const file=/^(?:mp(?:as|av)(?:base|dlta)\.vdm|mpengine\.dll|nis(?:base|full|dlta)\.vdm|nis(?:drv|engine)\.dll)$/i;
    for(const z of f){
      const x=a[z.AttemptId-1];
      if(!integer(z.AttemptId)||!x||!anchor(x,z.Line)||![z.Version,z.FromVersion,z.ToVersion].every(t=>optional(t,ver))||
          !!z.FromVersion!==!!z.ToVersion||!z.Name||typeof z.Name!=='string'||z.Name.length>256) return false;
      if(z.Stage==='PatchApplication'){
        if(z.FromVersion||z.Sha256!==null||!z.Version||!optional(z.Name,file)) return false;
      } else {
        const prefix=z.FromVersion?z.FromVersion+'_to_'+z.ToVersion+'_':'';
        if(!['PackageDiscovery','Update'].includes(z.Stage)||!z.Sha256||!optional(z.Sha256,hash)||
            !z.Name.toLowerCase().startsWith(prefix)||!optional(z.Name.slice(prefix.length).replace(/\._p$/i,''),file)) return false;
      }
    }
    let size=0;
    return ctx.every(z=>integer(z.AttemptId)&&a[z.AttemptId-1]&&(anchor(a[z.AttemptId-1],z.Line)||
      z.Line===a[z.AttemptId-1].FailureLine&&z.Stage==='AccumulatePackages'&&/^(?:MpSigStub\s+(?:failed|could not|was unable)\b|(?:ERROR|FAILURE)\s*:)/i.test(z.Text))&&
      ['Header','ProductSearch','AccumulatePackages','PackageDiscovery','PatchApplication','Update','ValidateUpdate'].includes(z.Stage)&&
      typeof z.Text==='string'&&z.Text.length&&z.Text.length<=4096&&!/[\r\n\0]/.test(z.Text)&&(size+=z.Text.length)<=8388608);
  }
  function showSignatureHistory(r) {
    const data=r.CABIntelligence.SignatureHistory,sources=arr(data.Sources),attempts=arr(data.Attempts);
    const files=arr(data.Files),components=arr(data.Components),context=arr(data.Context);
    const src=new Map(sources.map(x=>[x.Id,x])),byId=new Map(attempts.map(x=>[x.Id,x]));
    const outcomes=name=>attempts.filter(x=>x.Outcome===name).length;
    const count=(rows,key)=>rows.reduce((n,x)=>n+(number(x[key])??0),0);
    const incomplete=outcomes('Incomplete'),failed=attempts.filter(x=>x.FailureLine!=null).length,conflict=outcomes('Conflict');
    const changed=count(attempts,'Downgrades'),disagree=count(attempts,'Mismatches');
    const loss=count(sources,'LongLines')+count(sources,'Malformed'),omitted=count(sources,'ContextOmitted');
    const limited=sources.filter(x=>['Sampled','Failed'].includes(x.Status)).length;
    main.append(el('div','metrics',
      kpi('Recorded attempts',fmt(attempts.length),fmt(sources.length)+' logs including copies','updates'),
      kpi('Reported updates',fmt(outcomes('Updated')),fmt(failed)+' with explicit failures','events',failed?'warn':''),
      kpi('Need review',fmt(incomplete+conflict+outcomes('Unconfirmed')),fmt(incomplete)+' incomplete · '+fmt(conflict)+' conflicting','alert'),
      kpi('Version checks',fmt(count(attempts,'Validated')),fmt(changed)+' downgrades · '+fmt(disagree)+' mismatches','diagnostics',changed||disagree?'warn':'')));
    if(limited||loss||omitted) main.append(notice(fmt(limited)+' logs limited or unreadable · '+fmt(loss)+' damaged or overlong lines · '+fmt(omitted)+' context lines omitted.'));
    if(data.IncludesContext) main.append(notice('Local context is enabled. Command lines and package locations can be sensitive. Keep this report and its exports private.'));
    const selection=el('div'),target=el('div');
    let tables=[];
    const inspect=x=>{
      const s=src.get(x.SourceId)||{};
      detail('Update attempt #'+text(x.Id),
        group('Recorded outcome',descriptions([['Result',x.Outcome],['Start UTC',x.StartUtc],['End UTC',x.EndUtc],['Seconds',x.Seconds],
          ['Inventory product',x.Product],['Update product',x.UpdateProduct],['Reported product',x.ResultProduct],['Product ID',x.ProductId],['Status',x.ProductStatus],['Engine',x.EngineVersion],
          ['Stub',x.StubVersion],['Command stub',x.CommandStub],['Payload',x.PayloadVersion],
          ['Windows Update marker',x.WindowsUpdateStub],['Administrator',x.Administrator]])),
        group('Package',descriptions([['Discovered',x.Package],['Reported result',x.ResultPackage],
          ['Discovery ID',x.PackageId],['Update ID',x.UpdateId],['Location change recorded',x.LocationChanged],
          ['Signature source recorded',x.SignaturesUpdated],['Delta failure flag',x.DeltaFailure],['BDD failure flag',x.BddFailure],
          ['First error code',x.ErrorCode],['Warnings',x.Warnings],['Clock issue',x.ClockIssue],
          ['Partial',x.Partial],['Conflict',x.Conflict],['Downgrades',x.Downgrades],['Mismatches',x.Mismatches]])),
        group('Source evidence',descriptions([['Member',s.File],['Source SHA-256',s.Sha256],['Start line',x.StartLine],
          ['Success line',x.SuccessLine],['Failure line',x.FailureLine],['End line',x.EndLine],['Last line',x.LastLine]])),
        button('Focus this attempt',()=>{dialog.close();focus(x.Id);selection.scrollIntoView({block:'start'});}));
    };
    const link=col('Attempt','AttemptId',id=>byId.has(id)?button('#'+id,()=>inspect(byId.get(id)),'link'):text(id),true);
    function focus(id) {
      for(const t of tables) t.dispose?.();
      const pick=rows=>id==null?rows:rows.filter(x=>x.AttemptId===id);
      selection.replaceChildren(id==null?hint('Showing components and files from all attempts.'):
        el('div','line',hint('Showing records from attempt #'+id),button('Show all attempts',()=>focus(null))));
      tables=[grid('Signature components',pick(components),[
        link,col('Component','Component'),col('Installed','Installed'),col('Target','Target'),col('Original','Original'),
        col('Updated','Updated'),col('Change','Change'),col('Check',x=>x.Mismatch?'Mismatch':x.ValidationLine?'Compared':'No pair'),
        numCol('Inventory line','InventoryLine'),numCol('Target line','TargetLine'),numCol('Validation line','ValidationLine'),
        col('Recorded digest','Sha256',null,false,'path')],
        {size:9,filters:[['Component type',x=>x.Component],['Version change',x=>x.Change],['Version check',x=>x.Mismatch?'Mismatch':x.ValidationLine?'Compared':'No pair']],
          sub:'Checks compare the original and updated pair with available inventory and targets. Empty labels indicate missing evidence.'}),
        grid('Package files',pick(files),[link,col('Stage','Stage'),col('File','Name',null,false,'path'),col('Version','Version'),
          col('From','FromVersion'),col('To','ToVersion'),numCol('Line','Line'),col('Recorded digest','Sha256',null,false,'path')],
          {size:8,filters:[['Package stage',x=>x.Stage]],sub:'A file can appear at several stages. Recorded digests have not been verified against package bytes.'})];
      if(context.length) tables.push(grid('Private update context',pick(context),[link,col('Stage','Stage'),numCol('Line','Line'),col('Text','Text',null,false,'path')],
        {size:8,filters:[['Context stage',x=>x.Stage]],sub:'From explicitly included private log lines.'}));
      target.replaceChildren(...tables);
    }
    main.append(grid('Update attempts',attempts,[
      numCol('Attempt','Id'),openCol('Outcome','Outcome',inspect),col('Start UTC','StartUtc'),col('End UTC','EndUtc'),numCol('Seconds','Seconds'),
      col('Package','Package'),col('Stub','StubVersion'),col('Product status','ProductStatus'),col('Engine','EngineVersion'),
      numCol('Stages','PhaseCount'),numCol('Pairs','Validated'),numCol('Downgrades','Downgrades'),numCol('Mismatches','Mismatches'),
      numCol('Delta flag','DeltaFailure'),numCol('BDD flag','BddFailure'),col('Error','ErrorCode'),numCol('Warnings','Warnings'),
      numCol('Source','SourceId'),numCol('Start line','StartLine'),numCol('End line','EndLine')],
      {sort:2,size:10,filters:[['Update outcome',x=>x.Outcome],['Update package',x=>x.Package],['Update copy',x=>src.get(x.SourceId)?.Copy]],
        sub:'Select an outcome to inspect or focus that attempt. Updated requires a recorded success. Zero flags alone cannot establish success or current protection.'}),
      selection,target,
      grid('Update log sources',sources,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Status','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Attempts','Attempts'),numCol('Long','LongLines'),numCol('Damaged','Malformed'),numCol('Unclassified','Ignored'),
        numCol('Warnings','WarningLines'),numCol('Context omitted','ContextOmitted'),numCol('Duplicate of','DuplicateOf'),col('SHA-256','Sha256',null,false,'path')],
        {sub:'Byte-identical copies contribute once. Different logs can include overlapping attempts. Review these as recorded observations.'}));
    focus(null);
  }
