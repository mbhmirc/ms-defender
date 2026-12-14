  // Legacy snapshots predate update IDs and group assignments.
  function legacyRemediationRows(rows) {
    const groups=new Map();
    for(const row of rows) {
      const key=lower(row.Update);
      if(!groups.has(key)) groups.set(key,[]);
      groups.get(key).push(row);
    }
    const distinct=(list,key)=>new Set(list.map(x=>lower(x[key]))).size;
    return [...groups.values()].map(list=>({
      Update:list[0].Update,Devices:distinct(list,'DeviceId'),Cves:distinct(list,'CVE'),Records:list.length,
      CriticalDevices:distinct(list.filter(x=>lower(x.Severity)==='critical'),'DeviceId')
    }));
  }

  function exposureDate(value) {
    return text(value).replace(/(\d\d:\d\d:\d\d)\.\d+Z$/,'$1 UTC').replace(/(\d)T(\d)/,'$1 $2');
  }
  function exposureHistory() {
    const history=reports.map((r,index)=>({index,collection:r.Exposure?.AsOf,summary:r.Exposure?.Summary,imported:r.ReportMetadata.GeneratedAt})).filter(x=>x.summary);
    if(history.length<2) return;
    if(history.every(x=>Number.isFinite(Date.parse(x.collection)))) history.sort((a,b)=>Date.parse(a.collection)-Date.parse(b.collection));
    const rate=row=>row.summary.Devices?100*row.summary.CriticalDevices/row.summary.Devices:null;
    main.append(grid('Exposure history',history,[
      openCol('Collected',x=>x.collection?exposureDate(x.collection):'Import '+text(x.imported),x=>choose(x.index)),
      numCol('Devices',x=>x.summary.Devices),numCol('CVEs',x=>x.summary.Cves),
      numCol('Critical devices',x=>x.summary.CriticalDevices),
      col('Critical share',rate,v=>el('div','line',track(v/100),percent(v)),true,'','Critical share (%)'),
      numCol('KEV devices',x=>x.summary.KevDevices),numCol('Missing update',x=>x.summary.WithoutUpdate)
    ],{sub:'Select a snapshot to inspect it. Shares refer to devices in each export. A scope change can alter the denominator.'}));
  }

  function exposureChanges(c) {
    if(!c) return;
    const sub=c.Before&&c.After?exposureDate(c.Before)+' → '+exposureDate(c.After):'File order supplied by the operator. One or both collection times were unavailable.';
    const scope=fmt(c.SharedDevices)+(c.SharedDevices===1?' device':' devices')+' in both exports · '+fmt(c.NewDevices)+' newly represented · '+fmt(c.MissingDevices)+' missing';
    main.append(panel(head('Snapshot comparison',sub),body(
      el('div','metrics',
        kpi('Persistent',fmt(c.Persistent),'Same product and CVE','exposure'),
        kpi('Added',fmt(c.Added),'On a shared device','next','purple'),
        kpi('No longer listed',fmt(c.NoLongerListed),'On a shared device','compare'),
        kpi('Device changes',fmt(c.OnNewDevices+c.OnMissingDevices),'Findings on new or missing devices','device')),
      hint(scope+'. A missing record cannot confirm remediation. Changes in export scope can affect every total.'))));
    if(c.LegacyRows) main.append(notice(fmt(c.LegacyRows)+' baseline rows have an ambiguous device identifier and cannot be matched confidently.'));
    main.append(grid('Snapshot changes',arr(c.Changes),[
      col('Change','State',x=>tag(text(x),['New device','Device missing'].includes(x)?'warn':'info')),
      col('Device','Device'),col('CVE','CVE'),col('Product','Software'),col('Before','BeforeVersions'),
      col('After','AfterVersions'),col('Version changed','VersionChanged'),col('Vendor','Vendor'),col('Identity','Identity'),col('Device ID','DeviceId')
    ],{sub:'One row per device, CVE, vendor and product. Versions are grouped so an upgrade can be reviewed in context.',
      filters:[['Change types',x=>x.State],['Identity sources',x=>x.Identity]]}));
  }

  function referenceComparison(x) {
    if(number(x.NvdScore)==null) return x.NvdState||'No match';
    if(number(x.Score)==null) return 'No inventory score';
    return x.Score===x.NvdScore?'Same score':'Different score';
  }
  function validNvd(exposure) {
    const n=exposure.Nvd,s=n.Summary;
    if(!s||!Array.isArray(exposure.Records)||!Array.isArray(exposure.Inputs)||s.Files!==n.Sources.length||
      !s.Files||typeof s.TextIncluded!=='boolean') return false;
    const source=new Map(),meta=new Set(),lookup=new Map(),counts=new Map();
    const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/i.test(v);
    const count=v=>Number.isSafeInteger(v)&&v>=0;
    const input=(i,kind)=>Number.isInteger(i)&&exposure.Inputs[i-1]?.Kind===kind&&digest(exposure.Inputs[i-1].Sha256);
    let records=0,matched=0,different=0,later=0,ratingConflicts=0,textConflicts=0;
    for(const f of n.Sources) {
      if(!input(f.SourceInput,'NVD')||source.has(f.SourceInput)||!count(f.Records)||
        !count(f.MatchedRows)||f.MatchedRows>f.Records||!count(f.DecodedBytes)||!f.DecodedBytes||!digest(f.DecodedSha256)||
        !count(f.SelectedIds)||f.SelectedIds>f.MatchedRows) return false;
      if(f.Format==='NVD CVE 2.0') {
        if(![f.StartIndex,f.PageSize,f.TotalResults].every(count)||f.StartIndex>f.TotalResults||
          (f.PageSize===0&&f.TotalResults>f.StartIndex)||f.Records!==Math.min(f.PageSize,f.TotalResults-f.StartIndex)) return false;
      } else if(f.Format!=='NVD cache v1'||f.StartIndex!=null||f.PageSize!=null||f.TotalResults!=null) return false;
      if(f.VerifiedMetaInput!=null) {
        if(f.Format!=='NVD CVE 2.0'||!input(f.VerifiedMetaInput,'NVD META')||meta.has(f.VerifiedMetaInput)) return false;
        meta.add(f.VerifiedMetaInput);
      }
      source.set(f.SourceInput,f.SelectedIds);
      records+=f.Records;
      matched+=f.MatchedRows;
    }
    if(exposure.Inputs.some((x,i)=>x?.Kind==='NVD'?!source.has(i+1):x?.Kind==='NVD META'&&!meta.has(i+1))) return false;
    for(const a of n.Rows) {
      if(typeof a.CVE!=='string'||lookup.has(a.CVE)||!['Scored','Rejected','Conflict','No match','Unscored'].includes(a.State)||
        (a.State==='Scored'?(!Number.isFinite(a.Score)||a.Score<0||a.Score>10):a.Score!=null)||
        typeof a.TextConflict!=='boolean'||(!s.TextIncluded&&a.TextConflict)||
        ((!s.TextIncluded||a.TextConflict)&&(a.Action!=null||a.Description!=null))) return false;
      if(a.SourceInput!=null) {
        if(a.State==='No match'||!(source.get(a.SourceInput)>0)) return false;
        source.set(a.SourceInput,source.get(a.SourceInput)-1);
      } else if(!['Conflict','No match'].includes(a.State)) return false;
      if(a.TextConflict) textConflicts++;
      if(a.State==='Conflict'&&a.SourceInput!=null) {
        if(a.Severity!=null||a.Vector!=null) return false;
        ratingConflicts++;
      }
      const after=a.Modified&&exposure.AsOf?a.Modified>exposure.AsOf.slice(0,10):null;
      if(a.AfterSnapshot!==after) return false;
      if(after) later++;
      lookup.set(a.CVE,{a,devices:new Set(),rows:0,diffs:0});
      counts.set(a.State,1+(counts.get(a.State)||0));
    }
    for(const x of exposure.Records) {
      const match=lookup.get(x.CVE);
      if(!match||match.a.Score!==x.NvdScore||match.a.Severity!==x.NvdSeverity||match.a.State!==x.NvdState) return false;
      match.devices.add(x.Identity+'\x1f'+lower(x.DeviceId));
      match.rows++;
      if(referenceComparison(x)==='Different score') {match.diffs++;different++;}
    }
    for(const {a,rows,devices,diffs} of lookup.values())
      if(!rows||a.Findings!==rows||a.Devices!==devices.size||a.ScoreDifferences!==diffs) return false;
    const unresolved=(counts.get('Conflict')||0)-ratingConflicts;
    return [...source.values()].every(v=>v===0)&&s.Records===records&&s.ScoreDifferences===different&&s.AfterSnapshot===later&&
      [s.Revisions,s.Duplicates,s.Matched,s.DisputedRows].every(count)&&s.MetricConflicts===ratingConflicts&&s.TextConflicts===textConflicts&&
      (unresolved?s.DisputedRows>=2*unresolved:s.DisputedRows===0)&&
      s.Revisions+s.Duplicates+s.Matched-unresolved+s.DisputedRows===matched&&
      s.Matched+s.Missing===n.Rows.length&&s.Missing===(counts.get('No match')||0)&&
      s.Scored===(counts.get('Scored')||0)&&s.Unscored===(counts.get('Unscored')||0)&&
      s.Conflicts===(counts.get('Conflict')||0)&&s.Rejected===(counts.get('Rejected')||0);
  }

  function showAdvisories(e,columns) {
    const n=e.Nvd,s=n.Summary;
    const when=x=>x.AfterSnapshot===true?'Later than snapshot':x.AfterSnapshot===false?'On or before snapshot':'Date unknown';
    const version=x=>x.Version?'CVSS '+text(x.Version):'Version unknown';
    const badge=v=>tag(v,v==='Conflict'?'bad':v==='Scored'?'ok':v==='Rejected'?'warn':'info');
    main.append(panel(head('Reference coverage',fmt(s.Matched)+' of '+fmt(n.Rows.length)+' inventory identifiers matched · '+fmt(s.Files)+' local files'),
      body(el('div','run-times',tag(fmt(s.Scored)+' scored','ok'),tag(fmt(s.Unscored)+' without scores'),
        tag(fmt(s.Rejected)+' rejected'),tag(fmt(s.Conflicts)+' conflicts',s.Conflicts?'bad':'info'),tag(fmt(s.Missing)+' missing')),
        hint(fmt(s.ScoreDifferences)+' inventory rows have different scores. Different versions or assessment dates can give different results. Scores from each source are kept separately.'))));
    if(s.AfterSnapshot) main.append(notice(fmt(s.AfterSnapshot)+' reference records were modified after the inventory date. Check the publication and revision dates before using them in a historical comparison.'));
    if(s.Conflicts>s.MetricConflicts) main.append(notice('Some reference revisions conflict. The report withholds their scores until the inputs agree.','bad'));
    if(s.TextConflicts) main.append(notice('Some entries have conflicting descriptions or actions. Their text was withheld. Rating comparisons remain available.'));
    if(s.MetricConflicts) main.append(notice('Some equally ranked ratings disagree within an advisory. Scores are withheld for '+fmt(s.MetricConflicts)+' affected identifiers.','bad'));
    function open(x) {
      const file=e.Inputs?.[x.SourceInput-1];
      detail(text(x.CVE),group('Reference evidence',descriptions([
        ['Status',x.State==='Conflict'?(x.SourceInput==null?'Revisions disagree':'Ratings disagree'):x.State],['CVSS version',x.Version],['Base score',fmt(x.Score,1)],['Severity',x.Severity],
        ['Metric source',x.Origin],['Vector',x.Vector],['Weakness codes',x.Weaknesses],
        ['Published',x.Published],['Last modified',x.Modified],['Chronology',when(x)],
        ['CISA added',x.CisaAdded],['CISA due',x.CisaDue],['Input SHA-256',file?.Sha256]
      ])),x.TextConflict?notice('Advisory text withheld because sources disagree.'):null,
        x.Description?group('Advisory text',el('p','',text(x.Description))):null,
        x.Action?group('Recorded action',el('p','',text(x.Action))):null,
        grid('Linked inventory',arr(e.Records).filter(item=>item.CVE===x.CVE),columns,{size:6,sort:3}));
    }
    main.append(grid('NVD advisories',arr(n.Rows),[
      openCol('CVE','CVE',open),col('Status','State',badge),numCol('Base score','Score'),col('Severity','Severity'),
      col('Version','Version'),numCol('Devices','Devices'),numCol('Findings','Findings'),numCol('Disagreements','ScoreDifferences'),
      col('Modified','Modified'),col('Published','Published'),col('Source','Origin'),col('Weakness codes','Weaknesses'),
      col('CISA due','CisaDue'),col('CISA added','CisaAdded'),col('Vector','Vector'),numCol('Source input','SourceInput'),
      ...(s.TextIncluded?[col('Advisory','Description'),col('Action','Action')]:[])
    ],{sort:2,size:8,filters:[['NVD record status',x=>x.State],['CVSS version',version],['Revision timing',when]],
      sub:'Select a CVE to see its device records, original scores and source hash. The reference files only describe identifiers in this inventory.'}),
    grid('NVD inputs',arr(n.Sources),[
      numCol('Input','SourceInput'),col('Format','Format'),col('File date','Published'),numCol('Records','Records'),
      numCol('Matched rows','MatchedRows'),numCol('Selected IDs','SelectedIds'),numCol('Page size','PageSize'),numCol('Page start','StartIndex'),numCol('Reported total','TotalResults'),
      col('Metadata',x=>x.VerifiedMetaInput!=null?'META matched':'Not checked'),numCol('META input','VerifiedMetaInput'),
      numCol('Decoded bytes','DecodedBytes'),col('Decoded SHA-256','DecodedSha256'),
      col('File SHA-256',x=>e.Inputs?.[x.SourceInput-1]?.Sha256)
    ],{sub:fmt(s.Revisions)+' older revisions and '+fmt(s.Duplicates)+' duplicates reconciled. A page may cover only part of the catalog. A META match checks consistency with a supplied file. Obtain both files from a trusted source.'}));
  }

  function exposure(r) {
    const e=r.Exposure,rows=arr(e.Records),stats=e.Summary,ref=e.Reference||{};
    const distinct=(list,key)=>new Set(list.map(x=>lower(x[key]))).size;
    const groups=arr(e.Remediations).length?arr(e.Remediations):legacyRemediationRows(rows);
    const kev=ref.KevSupplied===true,epss=ref.EpssSupplied===true;
    const catalog=x=>x.Kev===true?'Listed':x.Kev===false?'No match':'Unknown';
    const probability=v=>number(v)==null?'—':fmt(100*v,5)+'%';
    const probCol=(title,key)=>col(title,key,probability,true,'',title+' (0 to 1)');
    const columns=[col('Device','Device'),col('CVE','CVE'),col('Severity','Severity'),numCol('CVSS','Score'),
      ...(e.Nvd?[numCol('NVD score','NvdScore'),col('NVD severity','NvdSeverity'),col('Reference',referenceComparison)]:[]),
      ...(kev?[col('KEV',catalog),col('Date added','KevAdded')]:[]),
      ...(epss?[probCol('EPSS','Epss'),probCol('Percentile','Percentile')]:[]),
      ...['Vendor','Software','Version','Update','UpdateId','Available','OS','FirstSeen','LastSeen','DeviceId'].map(k=>col(k,k))];
    main.append(el('div','metrics',kpi('Devices',fmt(stats?.Devices??distinct(rows,'DeviceId')),'In supplied export','device'),
      kpi('Unique CVEs',fmt(stats?.Cves??distinct(rows,'CVE')),'Across software versions','exposure'),
      kpi('Critical',fmt(stats?.CriticalDevices??distinct(rows.filter(x=>lower(x.Severity)==='critical'),'DeviceId')),'Affected devices','alert','bad'),
      kpi('Records',fmt(rows.length),fmt(e.Duplicates)+(e.Duplicates===1?' duplicate omitted':' duplicates omitted'),'diagnostics')));
    exposureHistory();
    if(e.ConflictingDuplicates) main.append(notice(fmt(e.ConflictingDuplicates)+(e.ConflictingDuplicates===1?' conflicting duplicate row':' conflicting duplicate rows')+'. Values from the first record were retained. Review the original exports.'));
    if(stats?.NameOnlyDevices) main.append(notice(fmt(stats.NameOnlyDevices)+(stats.NameOnlyDevices===1?' device uses a name':' devices use names')+' because an identifier was missing. A rename can break continuity.'));
    if(kev||epss) main.append(panel(head('Local reference files',e.AsOf?'Snapshot collected '+exposureDate(e.AsOf):'The inventory collection time was not supplied.'),
      body(descriptions([
        ...(kev?[['CISA KEV',text(ref.KevVersion)+' · '+fmt(stats?.KevCves)+(stats?.KevCves===1?' CVE listed':' CVEs listed')+' · '+fmt(stats?.KevDevices)+(stats?.KevDevices===1?' device represented':' devices represented')]]:[]),
        ...(epss?[['FIRST EPSS',text(ref.EpssModel)+' · '+text(ref.EpssDate)+' · '+fmt(stats?.ScoredCves)+(stats?.ScoredCves===1?' CVE scored':' CVEs scored')]]:[])
      ]),hint('A catalog match is a prioritisation signal. EPSS estimates are probabilities for a CVE over 30 days. Neither indicates compromise of a device. Check the reference dates.'))));
    exposureChanges(e.Comparison);
    if(e.Nvd) showAdvisories(e,columns);
    function inspect(groupRow) {
      const matched=rows.filter(x=>groupRow.Group!=null?x.Group===groupRow.Group:lower(x.Update)===lower(groupRow.Update));
      detail(text(groupRow.Update||groupRow.UpdateId||'No update supplied'),
        descriptions([['Vendor',groupRow.Vendor],['Update ID',groupRow.UpdateId],['Devices',fmt(groupRow.Devices)],['CVEs',fmt(groupRow.Cves)]]),
        grid('Matching findings',matched,columns,{sort:3,size:8}));
    }
    main.append(grid('Remediation coverage',groups,[
      openCol('Reported update',x=>x.Update||x.UpdateId||'No update supplied',inspect),col('Update ID','UpdateId'),
      numCol('Devices','Devices'),numCol('Critical devices','CriticalDevices'),
      ...(kev?[numCol('KEV devices','KevDevices')]:[]),...(epss?[probCol('Highest EPSS','MaxEpss')]:[]),
      numCol('CVEs','Cves'),numCol('Records','Records'),col('Vendor','Vendor')
    ],{sort:kev?4:3,sub:'Select an update to inspect its findings. Device counts can overlap across updates. Confirm applicability before scheduling work.'}),
      grid('Exposure records',rows,columns,{sort:3,filters:[['Severity',r=>r.Severity],
        ...(e.Nvd?[['Reference comparison',referenceComparison]]:[]),...(kev?[['KEV catalog',catalog]]:[]),['Operating systems',r=>r.OS],['Vendors',r=>r.Vendor]]}));
    if(arr(e.Inputs).length) main.append(grid('Import sources',arr(e.Inputs),[
      col('Source','Kind'),numCol('Bytes','Bytes'),col('SHA-256','Sha256')
    ],{sub:'Digests cover the original files, including any compression. They identify the supplied data without retaining input paths.'}));
  }
