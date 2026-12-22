  function stagedLogFiles(table,parser,pattern){
    if(!Array.isArray(table?.Files)||table.Files.length>4096) return null;
    const files=new Map();
    for(const f of table.Files){
      if(f?.Sha256&&lower(f.Parser)===lower(parser)&&pattern.test(f.File))files.set(f.File,f.Sha256);
    }
    return files;
  }
  function allLogMembers(sources,report,parser,pattern){
    if(!validSourceMembers(sources,report)) return false;
    const files=stagedLogFiles(report.SupportBundle,parser,pattern);
    return files?.size===sources.length&&sources.every(x=>files.get(x.File)===x.Sha256);
  }
  const sensitiveRegistryLabel=/password|secret|token|keymaterial|credential|tenantid|deviceid|userid|username|(?:^|\\)(?:exclusions?|paths|processes|extensions|ipaddresses|users|allowedapplications|protectedfolders|(?:asr|attacksurfacereduction)only(?:perrule)?exclusions)(?:\\|$)/i;
  const registryAscii=v=>typeof v==='string'&&v.length>0&&v.length<=256&&v.trim()===v&&!/[^\x20-\x7e]/.test(v);
  function registryKey(k,outside){
    if(!registryAscii(k)||/^(?:HKEY_|HK(?:LM|CU|CR|CC|U|PD|DD)(?:$|\\|:)|\\)/i.test(k)!==outside)return false;
    if(k==='.'||lower(k)==='exclusions')return true;
    return !sensitiveRegistryLabel.test(k)&&k.split('\\').every(x=>x===x.trim()&&/^[a-z][a-z0-9 _.-]{0,90}$/i.test(x));
  }
  function registryName(name,key){
    if(!registryAscii(name)||!/^(?:[a-z][a-z0-9 _.-]{0,90}|[0-9]{1,8}|\(default\))$/i.test(name))return false;
    if(lower(key)==='exclusions')return /^(?:DisableAutoExclusions|ExclusionsDisruptionMode)$/i.test(name);
    return !sensitiveRegistryLabel.test(name)||key==='.'&&lower(name)==='disabletokenrecovery';
  }
  function validRegistryIndex(h,report){
    const reg=/^(?:[^\\/]+\/)*MPRegistry\.txt(?:\.bak)?$/i,config=/^(?:[^\\/]+\/)*MPSupportEffectiveConfig\.json$/i;
    const rows=h.Values,s=h.Sources,cab=report.CABIntelligence;
    if(h.Format!=='RegistryIndex/1'||!Array.isArray(rows)||rows.length>50000||!cab||
        !validLogSources(s,125000,250000,reg)||!allLogMembers(s,report,'Defender state',reg))return false;
    const files=stagedLogFiles(report.SupportBundle,'Defender state',config);
    const manifest=stagedLogFiles(cab.Manifest,'EffectiveConfig',config);
    const settings=cab.Settings===undefined?[]:cab.Settings;
    if(!Array.isArray(settings)||settings.length>100000||!files)return false;
    const names=new Map(),counts=new Map(),identity=(k,n)=>lower(k)+'\n'+lower(n);
    const id=x=>x.Store+'\n'+identity(x.Key,x.Name);
    const multiple=s.filter(x=>x.Status!=='Duplicate').length!==1||s.some(x=>!['Parsed','Duplicate'].includes(x.Status))||!s.some(x=>x.Verified&&x.Copy==='Current')||
      new Set(files.values()).size>1;
    for(const [i,x] of settings.entries()){
      if(typeof x?.File!=='string'||x.File!==settings[0].File||typeof x.SourceHash!=='string'||!/^[a-f0-9]{64}$/i.test(x.SourceHash)||
          x.SourceHash!==files.get(x.File)||x.SourceHash!==manifest?.get(x.File))return false;
      if(!registryKey(x.Key,false)||!registryName(x.Setting,x.Key))continue;
      const key=identity(x.Key,x.Setting);
      names.set(key,names.has(key)?0:i+1);
    }
    const used=s.map(()=>({n:0,markers:0,clipped:0,warnings:0,first:0}));
    let p=null;
    for(const x of rows){
      const o=x.Store==='Additional',file=s[x.SourceId-1];
      if(!['Line','KeyLine','StoreLine','SourceId'].every(k=>Number.isSafeInteger(x[k])&&x[k]>0)||
          !file||x.Line>file.Lines||x.Line<x.KeyLine||x.KeyLine<x.StoreLine||
          !o&&(!['Effective policy','System policy','MDM policy','Preferences','SCC'].includes(x.Store)||x.KeyLine===x.StoreLine))return false;
      if(p&&(x.SourceId<p.SourceId||x.SourceId===p.SourceId&&(x.Line<=p.Line||
          x.KeyLine<=p.Line&&(x.KeyLine!==p.KeyLine||x.Key!==p.Key||x.StoreLine!==p.StoreLine)||
          x.StoreLine<=p.Line&&(x.StoreLine!==p.StoreLine||x.Store!==p.Store))))return false;
      if(x.Key!==null&&!registryKey(x.Key,o)||x.Name!==null&&(x.Key===null||!registryName(x.Name,x.Key)))return false;
      if(!registryAscii(x.Type)||!/^REG_[A-Z0-9_]{1,28}$/.test(x.Type))return false;
      const num=['REG_DWORD','REG_QWORD'].includes(x.Type),other=['REG_SZ','REG_MULTI_SZ','REG_EXPAND_SZ','REG_BINARY'].includes(x.Type);
      if(x.State==='Read'){
        if(!num||x.Name===null||!registryAscii(x.Value)||!/^(?:0|[1-9][0-9]{0,19})$/.test(x.Value)||
            BigInt(x.Value)>(x.Type==='REG_DWORD'?4294967295n:18446744073709551615n))return false;
      }else if(x.Value!==null||x.State!=='Clipped'&&(x.Name===null?x.State!=='Withheld':!num&&!other?x.State!=='Unsupported':
          !['Empty','Unset'].includes(x.State)&&(num?!['Invalid','Conflict'].includes(x.State):x.State!=='Withheld')))return false;
      const u=used[x.SourceId-1];
      if((!p||p.SourceId!==x.SourceId||p.StoreLine!==x.StoreLine)&&x.StoreLine!==x.KeyLine)u.markers++;
      if((!p||p.SourceId!==x.SourceId||p.KeyLine!==x.KeyLine)&&x.KeyLine!==x.Line)u.markers++;
      u.n++;
      if(x.State==='Clipped')u.clipped++;
      if(['Conflict','Invalid','Unsupported','Clipped'].includes(x.State)){u.first||=x.Line;u.warnings++;}
      if(x.Name!==null)counts.set(id(x),(counts.get(id(x))||0)+1);
      p=x;
    }
    for(const x of rows){
      let comparison,effective=null,index=null;
      if(x.Store==='Additional')comparison='Outside policy';
      else if(x.Name===null)comparison='Hidden';
      else if(multiple)comparison='Multiple logs';
      else if(counts.get(id(x))>1)comparison='Ambiguous';
      else {
        const n=names.get(identity(x.Key,x.Name));
        if(n===undefined)comparison='No match';
        else if(n===0)comparison='Ambiguous';
        else{
          index=n;
          const field=settings[n-1],v=field.Value;
          if(v===undefined)return false;
          if(Number.isSafeInteger(v)&&v>=0)effective=String(v);
          comparison=x.Value===null||effective===null?'Label only':x.Value===effective?'Agrees':'Differs';
        }
      }
      if(comparison!==x.Comparison||index!==x.SettingIndex||effective!==x.Effective)return false;
    }
    let lines=0,prefix=0;
    return s.every((f,i)=>{
      const u=used[i];
      lines+=f.Lines;prefix+=u.n;
      return f.Attempts===u.n&&f.WarningLines===u.warnings&&f.FirstWarning===u.first&&
        f.LongLines>=u.clipped&&f.Malformed<=f.Ignored&&f.Lines>=u.n+f.Ignored+u.markers&&!f.ContextOmitted&&
        f.LongLines+f.Malformed+u.n-u.clipped<=f.Lines&&
        (f.Status!=='Sampled'?f.Limit===null:(f.Limit==='Member line limit'&&f.Lines===125000||
          f.Limit==='Combined line limit'&&lines===250000||f.Limit==='Index size limit'&&prefix===50000));
    });
  }
  function registrySummary(rows){
    const grouped=new Map();
    for(const x of rows){
      const g=grouped.get(x.Store)||{Store:x.Store,Values:0,Numeric:0,Agrees:0,Differs:0,Other:0,Issues:0};
      grouped.set(x.Store,g);
      g.Values++;
      if(x.State==='Read')g.Numeric++;
      if(['Agrees','Differs'].includes(x.Comparison))g[x.Comparison]++;
      else g.Other++;
      if(['Conflict','Clipped','Invalid','Unsupported'].includes(x.State))g.Issues++;
    }
    return [...grouped.values()];
  }
  function showRegistry(r){
    const data=r.SupportBundle.Registry,v=data.Values,s=data.Sources,stats=registrySummary(v);
    const current=stats.find(g=>g.Store==='Effective policy'),sum=k=>stats.reduce((n,x)=>n+x[k],0);
    const active=(current?.Agrees||0)+(current?.Differs||0),other=sum('Differs')-(current?.Differs||0);
    const limited=s.filter(x=>['Failed','Sampled'].includes(x.Status)).length;
    main.append(el('div','metrics',
      kpi('Registry values',fmt(v.length),fmt(sum('Numeric'))+' readable numbers','registry'),
      kpi('Effective policy',fmt(current?.Agrees||0),fmt(active)+' values compared','endpoint'),
      kpi('Differences',fmt(sum('Differs')),fmt(other)+' outside effective policy','compare',sum('Differs')?'warn':''),
      kpi('Value issues',fmt(sum('Issues')),fmt(limited)+' limited or unreadable logs','alert',limited||sum('Issues')?'warn':'')));
    if(limited)main.append(notice('Some registry exports have incomplete coverage. Review the registry source table before drawing conclusions.'));
    main.append(notice('Comparisons use the same key and setting name in the saved effective configuration. Preferences, system policy and MDM can differ. The export cannot establish who wrote a value or which store won.','info'));
    const inspect=x=>{
      const source=s[x.SourceId-1],field=x.SettingIndex?r.CABIntelligence.Settings[x.SettingIndex-1]:null;
      const body=[
        group('Saved value',descriptions([['Store',x.Store],['Key',x.Key],['Label',x.Name],['Type',x.Type],['State',x.State],['Decimal value',x.Value]])),
        group('Effective configuration',field?descriptions([['Comparison',x.Comparison],['Decimal value',x.Effective],
          ['Reported source',field.Source],['Scope',field.Projection],['Setting row',x.SettingIndex],['Member',field.File],['SHA-256',field.SourceHash]]):
          hint(x.Comparison+'. No unique setting is linked to this value.')),
        group('Registry source',descriptions([['Member',source.File],['SHA-256',source.Sha256],['Value line',x.Line],['Key line',x.KeyLine],['Store line',x.StoreLine]]))
      ];
      if(x.State==='Read')body.push(commandSource({HeaderLine:x.Line,LastLine:x.Line,Registry:x},source,'registry'));
      detail((x.Name||x.Type)+' · line '+x.Line,...body);
    };
    const list=grid('Registry values',v,[numCol('Source','SourceId'),numCol('Line','Line'),col('Store','Store'),
      openCol('Setting','Name',inspect),col('Value','Value'),col('Effective','Effective'),col('Comparison','Comparison'),col('State','State'),
      col('Type','Type'),col('Key','Key',null,false,'path'),numCol('Setting row','SettingIndex'),numCol('Store line','StoreLine'),numCol('Key line','KeyLine')],
      {size:15,filters:[['Registry store',x=>x.Store],['Value comparison',x=>x.Comparison],['Value state',x=>x.State],['Value type',x=>x.Type],
        ['Registry source',x=>x.SourceId]],sub:'Open a setting to see the two sources. Text, binary payloads and sensitive labels are withheld.'});
    const jump=x=>{
      list.querySelector('input').value='';
      for(const field of list.querySelectorAll('select'))field.value='';
      const store=list.querySelector('[aria-label="Registry store"]');
      store.value=x.Store;store.dispatchEvent(new Event('change'));
      list.scrollIntoView({block:'start'});store.focus({preventScroll:true});
    };
    main.append(grid('Registry summary',stats,[openCol('Store','Store',jump),numCol('Values','Values'),numCol('Numeric','Numeric'),
      numCol('Agree','Agrees'),numCol('Differ','Differs'),numCol('Uncompared','Other'),numCol('Issues','Issues')],
      {sub:'Choose a store to filter the table. Additional Windows keys stay outside policy comparisons.'}),
      list,grid('Registry sources',s,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Reader','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Values','Attempts'),numCol('Ignored','Ignored'),numCol('Issues','WarningLines'),
        numCol('First issue','FirstWarning'),numCol('Long','LongLines'),numCol('Malformed','Malformed'),numCol('Duplicate of','DuplicateOf'),
        col('SHA-256','Sha256',null,false,'path')],{sub:'The digest covers every byte in each source. Identical copies contribute values once.'}));
  }
