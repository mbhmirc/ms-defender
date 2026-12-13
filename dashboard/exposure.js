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

  function exposure(r) {
    const e=r.Exposure,rows=arr(e.Records),stats=e.Summary,ref=e.Reference||{};
    const distinct=(list,key)=>new Set(list.map(x=>lower(x[key]))).size;
    const groups=arr(e.Remediations).length?arr(e.Remediations):legacyRemediationRows(rows);
    const kev=ref.KevSupplied===true,epss=ref.EpssSupplied===true;
    const catalog=x=>x.Kev===true?'Listed':x.Kev===false?'No match':'Unknown';
    const probability=v=>number(v)==null?'—':fmt(100*v,5)+'%';
    const probCol=(title,key)=>col(title,key,probability,true,'',title+' (0 to 1)');
    const columns=[col('Device','Device'),col('CVE','CVE'),col('Severity','Severity'),numCol('CVSS','Score'),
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
        ...(kev?[['KEV catalog',catalog]]:[]),['Operating systems',r=>r.OS],['Vendors',r=>r.Vendor]]}));
    if(arr(e.Inputs).length) main.append(grid('Import sources',arr(e.Inputs),[
      col('Source','Kind'),numCol('Bytes','Bytes'),col('SHA-256','Sha256')
    ],{sub:'Digests cover the original files, including any compression. They identify the supplied data without retaining input paths.'}));
  }
